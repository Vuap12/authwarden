import { readText, getLines } from '../utils/fileContext.js';

/**
 * Supply Chain Security Scanner
 */

// Network tools count only in command position (start, after ; & | ( or a path like /usr/bin/),
// and fetch only as a call: "node scripts/fetch-prebuilt.js" or "curl-helper.js" are file names.
const NETWORK_COMMAND = /(?:^|[\s;&|(`/])(?:curl|wget|nc|ncat)(?=\s|$)|\bfetch\s*\(|\b(?:bash|sh)\s+-i\b/i;

// Specs that npm resolves from a git host rather than the registry
const GIT_SPEC = /^(?:git\+|git:\/\/|git@|github:|gitlab:|bitbucket:|gist:|https?:\/\/)/i;
// GitHub shorthand: "org/repo" or "org/repo#ref" (semver ranges never contain a slash)
const GITHUB_SHORTHAND = /^[A-Za-z0-9][\w.-]*\/[\w.-]+(?:#\S*)?$/;

export function scanSupplyChain(file) {
  const findings = [];
  const fileName = file.name.toLowerCase();
  const relPath = file.relative.replace(/\\/g, '/');

  if (fileName !== 'package.json') return findings;

  const lines = getLines(file);
  /** Line of a JSON key, searched from its section when there is one; 1 when not found. */
  const keyLine = (key, section) => {
    const esc = (k) => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const from = section ? Math.max(0, lines.findIndex(l => new RegExp(`"${esc(section)}"\\s*:`).test(l))) : 0;
    const idx = lines.findIndex((l, i) => i >= from && new RegExp(`"${esc(key)}"\\s*:`).test(l));
    return idx === -1 ? 1 : idx + 1;
  };

  let pkg;
  try {
    pkg = JSON.parse(readText(file));
  } catch {
    return findings;
  }

  // 1. Check lifecycle scripts (postinstall, preinstall)
  if (pkg.scripts) {
    const dangerousHooks = ['preinstall', 'install', 'postinstall', 'prepublish'];
    for (const hook of dangerousHooks) {
      const script = pkg.scripts[hook];
      if (typeof script === 'string') {
        // Detect suspicious outbound network calls or code execution
        if (NETWORK_COMMAND.test(script) || /eval\s*\(/i.test(script) || /base64/i.test(script)) {
          findings.push({
            ruleId: 'SUPPLY-001',
            severity: 'CRITICAL',
            title: `Suspicious Lifecycle Script Detected in "${hook}"`,
            file: relPath,
            line: keyLine(hook, 'scripts'),
            snippet: `"${hook}": "${script}"`,
            description: `Package lifecycle script "${hook}" executes network or evaluation commands that can be used for supply chain exfiltration.`,
            remediation: 'Inspect the script closely. If unintended, remove the lifecycle hook or run npm install with --ignore-scripts in CI/CD.'
          });
        }
      }
    }
  }

  // 2. Check git dependencies without immutable SHA
    // optionalDependencies are installed too (only their failure is tolerated), so they count
  const depSections = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];
  for (const section of depSections) {
    const deps = pkg[section];
    if (deps && typeof deps === 'object') {
      for (const [depName, version] of Object.entries(deps)) {
        if (typeof version === 'string' && (GIT_SPEC.test(version) || GITHUB_SHORTHAND.test(version))) {
          // If not pinned to a 40-char SHA
          if (!/#[0-9a-f]{40}$/i.test(version)) {
            findings.push({
              ruleId: 'SUPPLY-002',
              severity: 'HIGH',
              title: `Unpinned Git Dependency: ${depName}`,
              file: relPath,
              line: keyLine(depName, section),
              snippet: `"${depName}": "${version}"`,
              description: `Dependency "${depName}" is fetched from a remote git branch/tag without an immutable 40-character commit hash pin. Upstream changes can break builds or inject malicious code.`,
              remediation: `Pin the dependency to a specific commit SHA: "${depName}": "git+https://github.com/org/repo.git#<full-commit-sha>"`
            });
          }
        }
      }
    }
  }

  return findings;
}
