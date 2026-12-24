import fs from 'fs';
import path from 'path';
import os from 'os';
import { execFileSync } from 'child_process';
import { runScan } from './index.js';
import { printTerminalReport } from './reporters/terminalReporter.js';
import { generateSarif, generateMarkdown, generateJson } from './reporters/sarifReporter.js';
import { generateHtml } from './reporters/htmlReporter.js';
import { colors } from './utils/colors.js';
import { createStagedSnapshot, gitHooksDir } from './utils/git.js';
import { watchTree, isRelevantChange, coalesceRuns } from './utils/watcher.js';
import { loadConfig } from './utils/config.js';
import { saveBaseline, applyBaseline } from './utils/baseline.js';
import { VERSION } from './utils/version.js';
import { getCategories } from './rules/catalog.js';

export async function cli(args = []) {
  if (args.includes('--help') || args.includes('-h') || args[0] === 'help') {
    printHelp();
    return 0;
  }

  if (args.includes('--version') || args.includes('-v') || args[0] === 'version') {
    console.log(`authwarden v${VERSION}`);
    return 0;
  }

  const command = args[0];

  if (command === 'init-hook') {
    return installPreCommitHook();
  }

  if (command === 'rules') {
    return listRules();
  }

  const routesOnly = command === 'routes';

  // Parse options and positional target argument. A mistyped flag (--stagd) or a flag left
  // without its value must stop the run: ignoring it silently changes what gets scanned or gated.
  const valFlags = new Set(['--format', '--output', '--fail-on', '--baseline', '--save-baseline', '--config']);
  const boolFlags = new Set(['--watch', '--staged', '--online', '--untrusted', '--verify', '--show-all']);
  const positionals = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if ((arg === 'scan' || arg === 'routes') && i === 0) continue;
    if (valFlags.has(arg)) {
      const value = args[i + 1];
      if (value === undefined || value.startsWith('-')) {
        console.error(colors.red(`Option ${arg} needs a value. Run "authwarden --help" for usage.`));
        return 2;
      }
      i++; // skip next arg (its value)
      continue;
    }
    if (arg.startsWith('-')) {
      const eq = arg.indexOf('=');
      const name = eq === -1 ? arg : arg.slice(0, eq);
      if (eq !== -1 && valFlags.has(name)) {
        if (eq === arg.length - 1) {
          console.error(colors.red(`Option ${name} needs a value. Run "authwarden --help" for usage.`));
          return 2;
        }
        continue;
      }
      if (eq === -1 && boolFlags.has(arg)) continue;
      console.error(colors.red(`Unknown option "${arg}". Run "authwarden --help" for usage.`));
      return 2;
    }
    positionals.push(arg);
  }

  let targetDir = positionals[0] || process.env.INPUT_PATH || '.';
  let tempZipDir = null;

  if (targetDir.toLowerCase().endsWith('.zip') && fs.existsSync(targetDir)) {
    try {
      tempZipDir = fs.mkdtempSync(path.join(os.tmpdir(), 'authwarden-unzip-'));
      execFileSync('unzip', ['-q', path.resolve(targetDir), '-d', tempZipDir]);
      targetDir = tempZipDir;
    } catch (err) {
      console.error(colors.red(`Failed to extract zip archive: ${err.message}`));
      return 2;
    }
  }

  // Untrusted mode: the scanned repository is input only (use for pull requests from forks)
  const untrusted = args.includes('--untrusted') || process.env.INPUT_UNTRUSTED === 'true' || process.env.AUTHWARDEN_UNTRUSTED === 'true';

  const customConfigPath = getArgValue(args, '--config');
  if (customConfigPath && !fs.existsSync(path.resolve(customConfigPath))) {
    console.error(colors.red(`Config file not found: ${customConfigPath}`));
    return 2;
  }
  // loadConfig reads a file path as the config itself, so a single-file target (scan mcp.json)
  // is searched from its directory instead of being parsed as configuration.
  let configSearchDir = targetDir;
  try {
    if (fs.statSync(targetDir).isFile()) configSearchDir = path.dirname(targetDir);
  } catch {
    // a missing target is reported by the scan
  }
  const loaded = customConfigPath || !untrusted ? loadConfig(customConfigPath || configSearchDir) : { config: {}, configPath: null };
  const config = loaded.config;

  // A config discovered inside the scanned repository may tune the scan, but it may not
  // make the tool write files, wait forever or open network connections.
  if (!customConfigPath && loaded.configPath) {
    const refused = ['output', 'watch', 'verify', 'online'].filter(k => config[k] !== undefined && config[k] !== false && config[k] !== null);
    for (const k of refused) delete config[k];
    if (refused.length) {
      console.error(colors.yellow(`[AuthWarden] Ignoring ${refused.map(k => '"' + k + '"').join(', ')} from ${loaded.configPath}: these options are only accepted on the command line or via --config.`));
    }
    const tuned = ['ignoreRules', 'ignorePaths', 'allowSecrets', 'authIdentifiers', 'baseline'].filter(k => Array.isArray(config[k]) ? config[k].length : config[k]);
    if (tuned.length) {
      console.error(colors.gray(`[AuthWarden] ${loaded.configPath} sets ${tuned.join(', ')}. Use --untrusted to ignore repository configuration.`));
    }
  }

  const isStaged = args.includes('--staged') || process.env.INPUT_STAGED === 'true';
  const isWatch = !routesOnly && (args.includes('--watch') || config.watch === true);

  const options = {
    online: args.includes('--online') || process.env.INPUT_ONLINE === 'true' || config.online === true,
    verify: args.includes('--verify') || process.env.INPUT_VERIFY === 'true' || config.verify === true,
    staged: isStaged,
    watch: isWatch,
    format: getArgValue(args, '--format') || process.env.INPUT_FORMAT || config.format || 'terminal',
    output: getArgValue(args, '--output') || process.env.INPUT_OUTPUT || config.output || null,
    failOn: getArgValue(args, '--fail-on') || process.env['INPUT_FAIL-ON'] || process.env.INPUT_FAIL_ON || config.failOn || 'high',
    // A baseline named in a config file is relative to that file, not to the working directory
    baseline: getArgValue(args, '--baseline') ||
      (typeof config.baseline === 'string' && config.baseline
        ? (loaded.configPath ? path.resolve(path.dirname(loaded.configPath), config.baseline) : config.baseline)
        : null),
    saveBaseline: getArgValue(args, '--save-baseline') || null,
    allowSecrets: config.allowSecrets || [],
    authIdentifiers: config.authIdentifiers || [],
    ignoreRules: config.ignoreRules || [],
    ignorePaths: config.ignorePaths || [],
    rulesDir: config.rulesDir || null,
    showAll: args.includes('--show-all'),
    untrusted
  };

  const FORMATS = ['terminal', 'html', 'sarif', 'markdown', 'md', 'json'];
  if (!FORMATS.includes(String(options.format).toLowerCase())) {
    console.error(colors.red(`Unknown --format "${options.format}". Use one of: terminal, html, sarif, markdown, json.`));
    return 2;
  }
  options.format = String(options.format).toLowerCase();
  const FAIL_LEVELS = ['critical', 'high', 'medium', 'low'];
  if (!FAIL_LEVELS.includes(String(options.failOn).trim().toLowerCase())) {
    console.error(colors.red(`Unknown --fail-on "${options.failOn}". Use one of: critical, high, medium, low.`));
    return 2;
  }
  options.failOn = String(options.failOn).trim().toLowerCase();
  if (options.output && options.format === 'terminal' && !routesOnly) {
    console.error(colors.yellow('[AuthWarden] --output is ignored with the terminal format; add --format html, sarif, markdown or json.'));
  }

  if (options.watch) {
    return startWatchMode(targetDir, options);
  }

  // Staged mode scans a snapshot of the git index: the content that would be committed
  let scanDir = targetDir;
  let stagedSnapshot = null;
  if (isStaged) {
    stagedSnapshot = createStagedSnapshot(targetDir);
    if (!stagedSnapshot) {
      console.error(colors.yellow('[AuthWarden] --staged needs a git repository; scanning the working tree instead.'));
    } else if (stagedSnapshot.onlyFiles.length === 0) {
      console.log(colors.green('✔ No staged git files to scan. Pre-commit check passed.'));
      return 0;
    } else {
      scanDir = stagedSnapshot.scanDir;
      options.onlyFiles = stagedSnapshot.onlyFiles;
    }
  }

  try {
    const scanResult = await runScan(scanDir, options);
    if (stagedSnapshot) scanResult.targetDir = path.resolve(targetDir) + ' (staged changes)';

    // Route inventory mode: list every discovered endpoint and how it is protected
    if (routesOnly) {
      return printRoutes(scanResult, options);
    }

    // Save baseline mode
    if (options.saveBaseline) {
      const savedPath = saveBaseline(options.saveBaseline, scanResult.findings, scanResult.stats);
      console.log(colors.green(`✔ Saved ${scanResult.findings.length} finding(s) to baseline: ${savedPath}`));
      return 0;
    }

    // Apply existing baseline (suppress historical findings)
    if (options.baseline) {
      const { newFindings, suppressedCount } = applyBaseline(scanResult.findings, options.baseline);
      scanResult.findings = newFindings;
      scanResult.suppressedBaselineCount = suppressedCount;
    }

    // Output formatting
    let outputText = '';
    if (options.format === 'sarif') {
      outputText = generateSarif(scanResult);
    } else if (options.format === 'markdown' || options.format === 'md') {
      outputText = generateMarkdown(scanResult);
    } else if (options.format === 'json') {
      outputText = generateJson(scanResult);
    } else if (options.format === 'html') {
      outputText = generateHtml(scanResult);
    } else {
      printTerminalReport(scanResult, options);
    }

    if (options.output && outputText) {
      fs.writeFileSync(path.resolve(options.output), outputText, 'utf8');
      console.log(colors.green(`Report saved to ${options.output}`));
    } else if (options.format !== 'terminal' && outputText) {
      console.log(outputText);
    }

    // Automatic GitHub Step Summary in GitHub Actions
    if (process.env.GITHUB_STEP_SUMMARY) {
      try {
        const summaryText = generateMarkdown(scanResult);
        fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `\n\n${summaryText}\n`, 'utf8');
      } catch {
        // ignore if not writable
      }
    }

    // Exit code evaluation
    const severityLevels = { critical: 4, high: 3, medium: 2, low: 1 };
    const threshold = severityLevels[options.failOn.toLowerCase()] || 3;

    const hasBlockingFinding = scanResult.findings.some(f => {
      const level = severityLevels[f.severity.toLowerCase()] || 0;
      return level >= threshold;
    });

    return hasBlockingFinding ? 1 : 0;
  } catch (err) {
    console.error(colors.red(`Error during scan: ${err.message}`));
    return 2;
  } finally {
    if (stagedSnapshot) stagedSnapshot.cleanup();
    if (tempZipDir && fs.existsSync(tempZipDir)) {
      try {
        fs.rmSync(tempZipDir, { recursive: true, force: true });
      } catch {
        // ignore cleanup error
      }
    }
  }
}

async function startWatchMode(targetDir, options) {
  console.log(colors.cyan(colors.bold(`\n👁️  AuthWarden Watch Mode Active`)));
  console.log(colors.gray(`Watching ${path.resolve(targetDir)} ... (Press Ctrl+C to stop)\n`));

  let debounceTimer = null;

  // A change saved while a scan runs queues one more scan instead of being dropped
  const triggerScan = coalesceRuns(async () => {
    try {
      console.clear();
      console.log(colors.gray(`[${new Date().toLocaleTimeString()}] File change detected, re-scanning...`));
      const res = await runScan(targetDir, options);
      if (options.baseline) {
        const { newFindings, suppressedCount } = applyBaseline(res.findings, options.baseline);
        res.findings = newFindings;
        res.suppressedBaselineCount = suppressedCount;
      }
      printTerminalReport(res, options);
    } catch (e) {
      console.error(colors.red(`Scan error: ${e.message}`));
    }
  });

  // Initial scan
  await triggerScan();

  try {
    const watcher = watchTree(targetDir, (rel) => {
      if (!isRelevantChange(rel, { outputFile: options.output })) return;
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(triggerScan, 150);
    });

    return new Promise(() => {
      process.on('SIGINT', () => {
        watcher.close();
        process.exit(0);
      });
    });
  } catch (err) {
    console.error(colors.red(`Watch mode error: ${err.message}`));
    return 1;
  }
}

function printRoutes(scanResult, options) {
  const routes = scanResult.routes || [];
  const summary = scanResult.stats.routes || { total: 0, protected: 0, unprotected: 0, unknown: 0 };

  if (options.format === 'json') {
    const text = JSON.stringify({ summary, routes }, null, 2);
    if (options.output) {
      fs.writeFileSync(path.resolve(options.output), text, 'utf8');
      console.log(colors.green(`Route inventory saved to ${options.output}`));
    } else {
      console.log(text);
    }
    return 0;
  }

  console.log('');
  // Proxy-only routes get their own number: counting them as protected makes the total look better than it is
  const proxyOnly = summary.proxyOnly || 0;
  console.log(colors.bold(`Route inventory: ${summary.total} route(s), ${summary.protected - proxyOnly} protected${proxyOnly ? `, ${proxyOnly} Proxy only` : ''}, ${summary.unprotected} without detected auth, ${summary.unknown || 0} unknown`));
  console.log(colors.gray('─'.repeat(72)));
  if (routes.length === 0) {
    console.log(colors.gray('  No routes discovered (supported: Next.js, Express, Fastify, FastAPI, Flask, ASP.NET Core, Spring).'));
  }
  const rank = (r) => r.auth === 'unprotected' ? 0 : r.auth === 'unknown' ? 1 : r.proxyOnly ? 2 : 3;
  const sorted = [...routes].sort((a, b) => (rank(a) - rank(b)) || a.path.localeCompare(b.path));
  for (const r of sorted) {
    const status = r.proxyOnly ? colors.cyan('PROXY ONLY ')
      : r.auth === 'protected' ? colors.green('PROTECTED  ') : r.auth === 'unknown' ? colors.cyan('UNKNOWN    ') : colors.yellow('UNPROTECTED');
    console.log(`  ${status} ${colors.bold(r.method.padEnd(7))}${r.path}`);
    console.log(colors.gray(`              ${r.file}:${r.line} · ${r.framework} · ${r.evidence}`));
  }
  console.log('');
  console.log(colors.gray('  "Unprotected" means no auth was detected statically; public endpoints such as login or health checks are expected here.'));
  console.log(colors.gray('  "Unknown" means middleware is present but not recognised as auth; name it under "authIdentifiers" in .authwardenrc.json if it is.'));
  if (summary.proxyOnly) {
    console.log(colors.gray('  "Proxy only" means the only check is in Next.js proxy.ts / middleware.ts, which Next.js does not treat as an'));
    console.log(colors.gray('  authorization boundary: a request that gets past it reaches the handler unchecked. Verify the session in the handler.'));
  }
  console.log('');
  return 0;
}

function getArgValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith('-')) {
    return args[idx + 1];
  }
  const eqArg = args.find(a => a.startsWith(flag + '='));
  // Everything after the first "=": --output=reports/a=b.html keeps its full path
  if (eqArg) return eqArg.slice(flag.length + 1);
  return null;
}

function printHelp() {
  console.log(`
${colors.bold(colors.cyan('AuthWarden'))} - Lightning-fast Static API & Authorization Vulnerability Scanner

${colors.bold('USAGE:')}
  authwarden scan [path] [options]
  authwarden routes [path] [--format json]
  authwarden init-hook
  authwarden rules

${colors.bold('OPTIONS:')}
  --watch             Continuous watch mode: re-scans instantly upon file save
  --format <type>     Output format: terminal (default), html, sarif, markdown, json
  --show-all          Terminal: list every finding, also when many AUTH-003 have LOW confidence
  --output <file>     Write report output to specified file
  --fail-on <level>   Threshold to exit with status 1: critical, high (default), medium, low
  --baseline <file>   Filter out historical findings from baseline file
  --save-baseline <f> Save current scan findings to baseline snapshot file
  --config <file>     Path to custom configuration file (.authwardenrc.json)
  --staged            Scan only staged git changes (fast for pre-commit hooks)
  --online            Look up dependency versions on OSV.dev (sends package names and versions only)
  --untrusted         Treat the scanned repo as input only: ignore its config, rules/, inline
                      suppressions and .gitignore (use for pull requests from forks)
  --verify            Safely verify detected secrets against live APIs (Stripe, GitHub, OpenAI, Anthropic, Slack)
  -v, --version       Show version number
  -h, --help          Show this help message

${colors.bold('EXAMPLES:')}
  $ npx authwarden-cli scan .
  $ npx authwarden-cli scan . --watch
  $ npx authwarden-cli scan . --format html --output report.html
  $ npx authwarden-cli scan . --save-baseline .authwarden-baseline.json
  $ npx authwarden-cli scan . --baseline .authwarden-baseline.json
  $ npx authwarden-cli scan . --verify
  $ npx authwarden-cli scan . --online
  $ npx authwarden-cli scan --staged
  $ npx authwarden-cli routes . --format json --output routes.json
  $ npx authwarden-cli init-hook
`);
}

function installPreCommitHook() {
  // Ask git where hooks live: core.hooksPath and linked worktrees (.git is a file) both move them
  const hookDir = gitHooksDir(process.cwd());
  if (!hookDir) {
    console.error(colors.red('Error: not inside a git repository. Run this inside the repository you want to protect.'));
    return 1;
  }
  const shownDir = path.relative(process.cwd(), hookDir) || hookDir;
  try {
    fs.mkdirSync(hookDir, { recursive: true }); // a core.hooksPath directory may not exist yet
  } catch (err) {
    console.error(colors.red(`Failed to create hooks directory ${shownDir}: ${err.message}`));
    return 1;
  }

  const hookFile = path.join(hookDir, 'pre-commit');
  const shownFile = path.join(shownDir, 'pre-commit');
  const hookScript = `#!/usr/bin/env sh
# AuthWarden Pre-commit Security Gate
echo "🛡️  Running AuthWarden pre-commit security check..."
npx --yes authwarden-cli scan . --staged --fail-on high
`;

  if (fs.existsSync(hookFile)) {
    console.error(colors.red(`Error: ${shownFile} already exists. Add this line to it instead:`));
    console.error('  npx --yes authwarden-cli scan . --staged --fail-on high');
    return 1;
  }

  try {
    fs.writeFileSync(hookFile, hookScript, { mode: 0o755 });
    console.log(colors.green(`✔ Successfully installed AuthWarden pre-commit hook in ${shownFile}!`));
    return 0;
  } catch (err) {
    console.error(colors.red(`Failed to write pre-commit hook: ${err.message}`));
    return 1;
  }
}

function listRules() {
  const sevColor = { CRITICAL: colors.red, HIGH: colors.yellow, MEDIUM: colors.blue, LOW: colors.gray };
  console.log('');
  console.log(colors.bold('AuthWarden Core Rule Catalog:'));
  console.log('─'.repeat(72));
  for (const { category, rules } of getCategories()) {
    console.log(colors.bold(category.toUpperCase() + ':'));
    for (const r of rules) {
      const paint = sevColor[r.severity] || colors.gray;
      const meta = colors.gray(`[${r.severity} · confidence ${r.confidence} · ${r.cwe}]`);
      console.log(`  • ${paint(r.id.padEnd(11))}${r.title} ${meta}`);
    }
    console.log('');
  }
  console.log(colors.bold('SCA & KNOWN VULNERABILITIES:'));
  console.log(`  • ${colors.red('CVE-xxxx'.padEnd(11))}Known vulnerable dependency (npm, PyPI, Go, Composer, NuGet, Maven)`);
  console.log(`  • ${'Reachability'.padEnd(11)} Import-level check: is the vulnerable package imported in source?`);
  console.log('');
  return 0;
}
