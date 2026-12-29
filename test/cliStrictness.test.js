import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';
import { cli } from '../src/cli.js';
import { colorEnabled } from '../src/utils/colors.js';

const BIN = fileURLToPath(new URL('../bin/authwarden.js', import.meta.url));

function tmpProject(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-strict-'));
  for (const [rel, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, rel), content);
  return dir;
}

test('an unknown option or a value option without its value stops the run with exit code 2', async () => {
  const dir = tmpProject({ 'a.js': 'console.log(1);' });
  try {
    assert.equal(await cli(['scan', dir, '--stagd']), 2);
    assert.equal(await cli(['scan', dir, '--fail-on']), 2);
    assert.equal(await cli(['scan', dir, '--format', '--staged']), 2);
    assert.equal(await cli(['scan', dir, '--output=']), 2);
    assert.equal(await cli(['scan', dir, '--format=json', '--fail-on=low', '--untrusted']), 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a single JSON file given as the target is scanned, not read as configuration', () => {
  const dir = tmpProject({
    'mcp.json': JSON.stringify({ ignoreRules: ['MCP-001', 'MCP-002'], mcpServers: { sh: { command: 'bash', args: ['-c', '/'] } } })
  });
  try {
    const run = spawnSync(process.execPath, [BIN, 'scan', path.join(dir, 'mcp.json'), '--format', 'json'], { encoding: 'utf8', cwd: dir });
    const report = JSON.parse(run.stdout);
    assert.ok(report.findings.some(f => f.ruleId.startsWith('MCP-')), 'MCP findings are reported');
    assert.equal(report.stats.suppressed.config, 0);
    assert.doesNotMatch(run.stderr, /config/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('colour: NO_COLOR wins, FORCE_COLOR=0 disables, other FORCE_COLOR values enable, else the TTY decides', () => {
  assert.equal(colorEnabled({ NO_COLOR: '1', FORCE_COLOR: '1' }, true), false);
  assert.equal(colorEnabled({ NO_COLOR: '', FORCE_COLOR: '1' }, true), false);
  assert.equal(colorEnabled({ FORCE_COLOR: '0' }, true), false);
  assert.equal(colorEnabled({ FORCE_COLOR: 'false' }, true), false);
  assert.equal(colorEnabled({ FORCE_COLOR: '1' }, false), true);
  assert.equal(colorEnabled({}, true), true);
  assert.equal(colorEnabled({}, false), false);
});
