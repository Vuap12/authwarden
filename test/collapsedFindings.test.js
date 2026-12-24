import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';

// Many AUTH-003 findings with LOW confidence become one line in the terminal; every other output keeps them.

const BIN = fileURLToPath(new URL('../bin/authwarden.js', import.meta.url));
const lookup = (n) => `export async function GET(req, { params }) {
  const session = await auth();
  if (!session) return new Response('x', { status: 401 });
  return Response.json(await db.item${n}.findUnique({ where: { id: params.id } }));
}
`;

function withLookups(count, extra, run) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-collapse-'));
  const files = { 'package.json': '{"dependencies":{"next":"16.5.2"}}', ...extra };
  for (let n = 0; n < count; n++) files[`app/api/item${n}/[id]/route.ts`] = lookup(n);
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  const { GITHUB_STEP_SUMMARY, ...env } = process.env;
  try {
    run((...args) => {
      const r = spawnSync(process.execPath, [BIN, 'scan', dir, ...args], { encoding: 'utf8', env: { ...env, NO_COLOR: '1' } });
      return { code: r.status, out: r.stdout.replace(/\x1b\[[0-9;]*m/g, '') };
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const listed = (out) => (out.match(/Location:.*item\d+/g) || []).length;

test('many LOW confidence AUTH-003 findings are one line in the terminal', () => {
  withLookups(5, {}, (scan) => {
    const { code, out } = scan();
    assert.equal(listed(out), 0, out);
    assert.match(out, /AUTH-003: 5 possible BOLA \/ IDOR finding\(s\) with LOW confidence in 5 file\(s\)/);
    assert.match(out, /--show-all/);
    assert.match(out, /5 total finding\(s\), 5 not listed/);
    assert.equal(code, 1, 'they still count for --fail-on');
    assert.equal(scan('--fail-on', 'critical').code, 0);
  });
});

test('--show-all lists them, and the other formats always do', () => {
  withLookups(5, {}, (scan) => {
    const all = scan('--show-all');
    assert.equal(listed(all.out), 5);
    assert.doesNotMatch(all.out, /not listed/);
    assert.equal(all.code, 1);
    assert.equal(JSON.parse(scan('--format', 'json').out).findings.filter(f => f.ruleId === 'AUTH-003').length, 5);
    assert.equal(JSON.parse(scan('--format', 'sarif').out).runs[0].results.length, 5);
    for (const format of ['markdown', 'html']) assert.match(scan('--format', format).out, /item4/, format);
  });
});

test('a few of them are listed in full', () => {
  withLookups(3, {}, (scan) => {
    const { out } = scan();
    assert.equal(listed(out), 3);
    assert.doesNotMatch(out, /not listed/);
  });
});

test('other findings, also with LOW confidence, are always listed', () => {
  const open = "export async function POST(req) {\n  if (!(await auth()) && settings.private) return new Response('x', { status: 401 });\n  await db.post.create({ data: { title: 'x' } });\n}\n";
  withLookups(5, { 'app/api/posts/route.ts': open }, (scan) => {
    const { out } = scan();
    assert.match(out, /AUTH-002/);
    assert.match(out, /Location: app\/api\/posts\/route\.ts/);
    assert.match(out, /Confidence: LOW/);
    assert.equal(listed(out), 0);
  });
});
