import { colors, badge } from '../utils/colors.js';
import { VERSION } from '../utils/version.js';

// Finding text comes from the scanned files. Raw control characters (ESC, CSI, BEL...) would let a
// hostile repository rewrite the terminal, hide findings or set the window title, so they are
// printed as visible \xNN escapes instead. Tab is harmless and kept.
const safe = (v) => String(v ?? '').replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/g, c => '\\x' + c.charCodeAt(0).toString(16).padStart(2, '0'));

// LOW confidence AUTH-003 is a reading list (the owner check may sit where a static scan cannot see it).
// Printed in full it buries the other findings, so more than this many become one line.
const MAX_LOW_AUTH003 = 3;
const isLowAuth003 = (f) => f.ruleId === 'AUTH-003' && f.confidence === 'LOW';

export function printTerminalReport(scanResult, { showAll = false } = {}) {
  const { findings, stats, targetDir } = scanResult;

  // Print Banner
  console.log('');
  console.log(colors.cyan(colors.bold('   ___         __  __    _      __              __          ')));
  console.log(colors.blue(colors.bold('  / _ | __ __ / /_/ /_  | | /| / /__ _____ ___ / /__ ___    ')));
  console.log(colors.magenta(colors.bold(' / __ |/ // // __/ _ \\  | |/ |/ / _ `/ __// _  / -_) _ \\   ')));
  console.log(colors.red(colors.bold('/_/ |_|\\_,_/ \\__/_//_/  |__/|__/\\_,_/_/   \\_,_/\\__/_//_/ ') + colors.gray('v' + VERSION)));
  console.log(colors.gray(' ──────────────────────────────────────────────────────────────────────────'));
  
  // Target & Environment Info
  console.log(` ${colors.green('✔')} Target: ${colors.bold(safe(targetDir))}`);
  if (stats.frameworks?.length) {
    console.log(` ${colors.green('✔')} Frameworks: ${stats.frameworks.map(f => colors.cyan(f)).join(', ')}`);
  }
  console.log(` ${colors.green('✔')} Scanned ${colors.bold(stats.filesScanned)} files in ${colors.cyan(stats.durationMs + 'ms')}`);
  if (scanResult.suppressedBaselineCount) {
    console.log(` ${colors.cyan('ℹ')} Baseline: ${colors.bold(scanResult.suppressedBaselineCount)} historical finding(s) suppressed.`);
  }

  if (stats.osv) {
    console.log(stats.osv.state === 'ok'
      ? ` ${colors.green('✔')} OSV.dev: ${colors.bold(stats.osv.packagesQueried)} package version(s) checked, ${colors.bold(stats.osv.vulnerablePackages)} with known advisories`
      : ` ${colors.yellow('▲')} OSV.dev lookup failed (${stats.osv.message}); results below use the offline database only`);
  }
  if (stats.routes?.total) {
    console.log(` ${colors.green('✔')} Routes: ${colors.bold(stats.routes.total)} discovered, ${colors.bold(stats.routes.unprotected)} without detected auth, ${colors.bold(stats.routes.unknown || 0)} unknown${stats.routes.proxyOnly ? `, ${colors.bold(stats.routes.proxyOnly)} protected by Proxy only` : ''} ${colors.gray('(run "authwarden routes" for the inventory)')}`);
  }

  if (stats.suppressed && (stats.suppressed.config || stats.suppressed.inline)) {
    console.log(` ${colors.cyan('ℹ')} Suppressed: ${colors.bold(stats.suppressed.config || 0)} by configuration, ${colors.bold(stats.suppressed.inline || 0)} by inline comments`);
  }
  for (const warning of stats.warnings || []) {
    console.log(` ${colors.yellow('▲')} ${safe(warning)}`);
  }

  // Coverage Transparency Scorecard
  if (stats.coverageScorecard && stats.coverageScorecard.length > 1) {
    console.log(colors.gray(' ──────────────────────────────────────────────────────────────────────────'));
    console.log(` ${colors.bold('Coverage Transparency:')}`);
    for (const item of stats.coverageScorecard) {
      const statusIcon = item.status === 'ACTIVE' ? colors.green('✔ ACTIVE') : colors.yellow('▲ LIMITED');
      console.log(`   ${statusIcon}  ${colors.bold(item.target.padEnd(25))} ${colors.gray(item.detail)}`);
    }
  }
  console.log(colors.gray(' ──────────────────────────────────────────────────────────────────────────'));
  console.log('');

  if (findings.length === 0) {
    const msg = scanResult.suppressedBaselineCount
      ? `No new vulnerabilities detected! (${scanResult.suppressedBaselineCount} historical finding(s) suppressed via baseline)`
      : 'No authorization flaws or security vulnerabilities detected!';
    console.log(` ${colors.bgGreen(colors.black(colors.bold(' PASS ')))} ${colors.green(colors.bold(msg))}`);
    console.log('');
    return;
  }

  const low = findings.filter(isLowAuth003);
  const collapsed = !showAll && low.length > MAX_LOW_AUTH003 ? low : [];

  // Print Findings
  findings.forEach((finding) => {
    if (collapsed.length && isLowAuth003(finding)) return;
    let sevBadge;
    if (finding.severity === 'CRITICAL') {
      sevBadge = badge('CRITICAL', colors.bgRed, colors.bold);
    } else if (finding.severity === 'HIGH') {
      sevBadge = badge('HIGH', colors.bgYellow, colors.black);
    } else if (finding.severity === 'MEDIUM') {
      sevBadge = badge('MEDIUM', colors.bgBlue, colors.white);
    } else {
      sevBadge = badge('LOW', colors.bgCyan, colors.black);
    }

    const verification = finding.verification;
    let verifyBadge = '';
    if (verification) {
      verifyBadge = verification.verified 
        ? ` ${colors.bgGreen(colors.black(' LIVE VERIFIED '))}` 
        : ` ${colors.gray('(Revoked / Inactive)')}`;
    }

    console.log(` ${sevBadge} ${colors.bold(safe(finding.ruleId))}: ${colors.bold(safe(finding.title))}${verifyBadge}`);
    console.log(`   ${colors.gray('Location:')} ${colors.cyan(safe(finding.file + ':' + finding.line))}`);

    if (finding.snippet) {
      console.log(`   ${colors.gray('Snippet:')}  ${colors.red(safe(finding.snippet))}`);
    }
    if (finding.dataFlow) {
      console.log(`   ${colors.yellow('Data Flow:')} Line ${finding.dataFlow.sourceLine} [${colors.gray(safe(finding.dataFlow.sourceCode))}] ${colors.cyan('➔')} Line ${finding.dataFlow.sinkLine} [${colors.red(safe(finding.dataFlow.sinkCode))}]`);
    }
    if (finding.confidence) {
      console.log(`   ${colors.gray('Confidence:')} ${safe(finding.confidence)}${finding.cwe ? colors.gray(' · ' + safe(finding.cwe)) : ''}`);
    }
    if (finding.description) {
      console.log(`   ${colors.gray('Detail:')}   ${safe(finding.description)}`);
    }
    if (finding.remediation) {
      console.log(`   ${colors.green('Fix:')}      ${safe(finding.remediation)}`);
    }
    console.log('');
  });

  if (collapsed.length) {
    const files = new Set(collapsed.map(f => f.file)).size;
    console.log(` ${badge('REVIEW', colors.bgCyan, colors.black)} ${colors.bold('AUTH-003')}: ${colors.bold(collapsed.length)} possible BOLA / IDOR finding(s) with LOW confidence in ${files} file(s), not listed here`);
    console.log(`   ${colors.gray('Detail:')}   A record is read or changed by an id from the request and no owner check was found next to it. Many are fine: the check may be elsewhere.`);
    console.log(`   ${colors.gray('List:')}     add ${colors.cyan('--show-all')}. They still count in the summary and for --fail-on, and are in the JSON, SARIF, Markdown and HTML reports.`);
    console.log('');
  }

  // Summary Metrics
  const criticals = findings.filter(f => f.severity === 'CRITICAL').length;
  const highs = findings.filter(f => f.severity === 'HIGH').length;
  const mediums = findings.filter(f => f.severity === 'MEDIUM').length;
  const lows = findings.filter(f => f.severity === 'LOW').length;

  console.log(colors.gray(' ──────────────────────────────────────────────────────────────────────────'));
  console.log(` ${colors.bold('Summary:')} ` +
    (criticals > 0 ? colors.red(colors.bold(`${criticals} Critical `)) : '') +
    (highs > 0 ? colors.yellow(colors.bold(`${highs} High `)) : '') +
    (mediums > 0 ? colors.blue(`${mediums} Medium `) : '') +
    (lows > 0 ? colors.gray(`${lows} Low `) : '') +
    `• ${findings.length} total finding(s)${collapsed.length ? `, ${collapsed.length} not listed` : ''}`);
  console.log(colors.gray(' ──────────────────────────────────────────────────────────────────────────'));
  console.log('');
}
