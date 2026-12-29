import { readText, getLines, isTestPath, lineAt } from '../utils/fileContext.js';

/**
 * Secret Scanner with Precision Regexes and Automatic Redaction.
 */

export const SECRET_RULES = [
  {
    id: 'SEC-001',
    name: 'AWS Access Key ID',
    severity: 'CRITICAL',
    type: 'aws_key',
    regex: /\b(AKIA|ASIA|AROA|AIPA)[A-Z0-9]{16}\b/g
  },
  {
    id: 'SEC-002',
    name: 'GitHub Personal Access Token',
    severity: 'CRITICAL',
    type: 'github_pat',
    // ghp_ personal, gho_ OAuth, ghu_ / ghs_ app user and server, ghr_ refresh
    regex: /\b(gh[pousr]_[A-Za-z0-9]{36,}(?![A-Za-z0-9_])|github_pat_[A-Za-z0-9_]{82})\b/g
  },
  {
    id: 'SEC-003',
    name: 'OpenAI API Secret Key',
    severity: 'CRITICAL',
    type: 'openai_key',
    // No upper bound: sk-proj- keys are ~164 characters with inner dashes, and a match that
    // stopped early would leave the rest of the key unmasked in every report
    regex: /\bsk-(?:proj-|live-)?[a-zA-Z0-9_-]{32,}(?![a-zA-Z0-9_-])/g
  },
  {
    id: 'SEC-004',
    name: 'Stripe Live Secret Key',
    severity: 'CRITICAL',
    type: 'stripe_key',
    // No upper bound: current keys are sk_live_51 plus ~97 characters, and a match cut
    // short would be missed by the old \b or leave the tail unmasked
    regex: /\b[sr]k_live_[0-9a-zA-Z]{24,}(?![0-9a-zA-Z])/g
  },
  {
    id: 'SEC-005',
    name: 'Slack Bot / Webhook Token',
    severity: 'HIGH',
    type: 'slack_token',
    // xoxb- bot, xoxp- user, xoxa- / xoxr- / xoxs- legacy and refresh, xapp- app-level
    regex: /\b(xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}|xox[aprs]-[0-9]{8,}-[0-9A-Za-z-]{20,}|xapp-[0-9]-[A-Z0-9]{8,}-[0-9]{8,}-[a-f0-9]{32,}|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[a-zA-Z0-9]+)\b/g
  },
  {
    id: 'SEC-006',
    name: 'Google Cloud API Key',
    severity: 'HIGH',
    type: 'gcp_key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g
  },
  {
    id: 'SEC-007',
    name: 'Database Connection String with Credentials',
    severity: 'CRITICAL',
    type: 'db_uri',
    // ADO.NET form: one lookahead for the user and one lazy run to the password, so each
    // "Server=" start costs linear time (chained lazy segments backtracked polynomially)
    // rediss is Redis over TLS; the user is optional because Redis AUTH against the
    // default user is written with an empty user and only a password
    regex: /\b(?:postgres|postgresql|mysql|mongodb|mongodb\+srv|rediss?):\/\/(?:[a-zA-Z0-9_]+)?:[^@\s/:]+@[a-zA-Z0-9.-]+(?::[0-9]+)?(?:\/[a-zA-Z0-9_.-]*)?|(?:Server|Data Source)\s*=(?=[^"'\r\n]*?(?:User\s*Id|Uid|User)\s*=)[^"'\r\n]*?(?:Password|Pwd)\s*=[^;"'\r\n]+/gi
  },
  {
    id: 'SEC-008',
    name: 'Private Cryptographic Key',
    severity: 'CRITICAL',
    type: 'private_key',
    // PGP armor ends in "KEY BLOCK-----" rather than "KEY-----"
    regex: /-----BEGIN\s+(?:RSA|OPENSSH|EC|PGP|DSA)?\s*PRIVATE\s+KEY(?:\s+BLOCK)?-----/g
  },
  {
    id: 'SEC-009',
    name: 'Anthropic API Key',
    severity: 'CRITICAL',
    type: 'anthropic_key',
    regex: /\bsk-ant-api[0-9]{2}-[a-zA-Z0-9_\-]{80,100}\b/g
  },
  {
    id: 'SEC-010',
    name: 'Generic High-Entropy Secret / Token',
    severity: 'HIGH',
    type: 'high_entropy_secret',
    entropyThreshold: 3.8,
    // No upper bound: a longer value is no less secret, and the class cannot cross the quotes
    regex: /(?:api[_-]?secret|api[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key)\s*[:=]\s*['"]([a-zA-Z0-9_\-+/]{24,})['"]/gi
  }
];

const APP_SECRET_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py']);
const APP_SECRET_PATTERNS = [
  // process.env.JWT_SECRET || 'superSecret'
  { fallback: true, regex: /\bprocess\.env\.\w*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|PRIVATE_?KEY)\w*\s*(?:\|\||\?\?)\s*(['"`])([^'"`\n]{4,})\1/gi },
  // os.environ.get('SECRET_KEY') or 'x'   os.getenv('SECRET_KEY', 'x')
  { fallback: true, regex: /\bos\.(?:environ\.get|getenv)\s*\(\s*['"]\w*(?:SECRET|PASSWORD|TOKEN|API_?KEY)\w*['"]\s*(?:\)\s*or\s*|,\s*)(['"])([^'"\n]{4,})\1/gi },
  // secret: 'keyboard cat'   cookieSecret: "..."   app.config['SECRET_KEY'] = 'random'   SECRET_KEY = 'x'
  { fallback: false, regex: /\b(?:secret|cookieSecret|sessionSecret|jwtSecret|secretOrKey|secretOrPrivateKey|cryptoKey|SECRET_KEY|JWT_SECRET(?:_KEY)?)\b['"]?\s*\]?\s*[:=]\s*(['"])([^'"\n]{4,})\1/g }
];

export function calculateShannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const frequencies = {};
  for (const char of str) {
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(frequencies)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function redactSecret(secret) {
  if (!secret || secret.length < 8) return '********';
  const prefix = secret.slice(0, 4);
  const suffix = secret.slice(-3);
  return `${prefix}${'*'.repeat(Math.max(6, secret.length - 7))}${suffix}`;
}

const DEFAULT_DB_PASSWORDS = new Set(['postgres', 'password', 'pass', 'passwd', 'root', 'secret', 'admin', 'example', 'changeme', 'test', 'mysql', 'mongo', 'redis', 'user', 'dev', 'devpassword', 'docker']);
/** scheme://user:pass@host where the host is local or a bare service name and the password is a stock default. */
function isLocalDefaultConnection(uri) {
  const m = String(uri).match(/:\/\/([^:@\s/]*):([^@\s]+)@([a-zA-Z0-9.-]+)/);
  if (!m) return false;
  const [, user, pass, host] = m;
  const localHost = host === 'localhost' || host === '127.0.0.1' || host === '0.0.0.0' || host === 'host.docker.internal' || !host.includes('.');
  return localHost && (pass.toLowerCase() === user.toLowerCase() || DEFAULT_DB_PASSWORDS.has(pass.toLowerCase()));
}

const PRIVATE_KEY_MARKER = /-----BEGIN\s+(?:[A-Z]+\s+)?PRIVATE\s+KEY(?:\s+BLOCK)?-----/;

/** Masks only the password of a connection string so the host stays readable. */
function maskConnectionString(value) {
  return value
    .replace(/(:\/\/[^:@\s/]*:)[^@\s]+(@)/, '$1***$2')
    // A password may contain spaces (detection allows them), so mask up to the next separator
    .replace(/((?:Password|Pwd)\s*=\s*)[^;"'\r\n]+/gi, '$1***');
}

/**
 * Masks the given secrets in any text built from a source line (a snippet that may
 * have been trimmed or cut short): whole occurrences, and a secret's prefix left at
 * the end of a truncated text.
 * @param secrets  [{ value, type }] as found by scanSecrets
 */
export function redactText(text, secrets) {
  if (!text || !secrets || secrets.length === 0) return text;
  let out = String(text);
  const ordered = [...secrets].filter(s => s.value && s.type !== 'private_key').sort((a, b) => b.value.length - a.value.length);
  for (const { value, type } of ordered) {
    out = out.split(value).join(type === 'db_uri' ? maskConnectionString(value) : redactSecret(value));
    // Cut short in the middle of the secret: mask the visible part
    for (let n = Math.min(value.length - 1, out.length); n >= 8; n--) {
      if (out.endsWith(value.slice(0, n))) {
        out = out.slice(0, out.length - n) + value.slice(0, 4) + '*'.repeat(n - 4);
        break;
      }
    }
  }
  const key = out.match(PRIVATE_KEY_MARKER);
  if (key) out = out.slice(0, key.index + key[0].length) + ' [key material redacted]';
  return out;
}

/**
 * Builds the snippet for a source line: every secret found on that line is
 * masked (not just the one a finding is about), and nothing after a private
 * key header is printed.
 */
function redactLine(lineText, secretsOnLine) {
  return redactText(lineText, secretsOnLine).trim().slice(0, 300);
}

function compileAllowlist(patterns) {
  if (!Array.isArray(patterns)) return [];
  const compiled = [];
  for (const p of patterns) {
    try {
      compiled.push(new RegExp(p));
    } catch {
      // ignore invalid allowlist pattern
    }
  }
  return compiled;
}

/**
 * @param options.allowSecrets  regex strings; a match against the secret value or its
 *                              source line suppresses the finding (known test keys, etc.)
 */
export function scanSecrets(file, options = {}) {
  const findings = [];
  const allowlist = compileAllowlist(options.allowSecrets);
  const content = readText(file);
  if (content === null) return findings;

  // In test and example files, a line that says it is a placeholder is believed; the rest is scanned
  const lenientFile = isTestPath(file.relative) || file.relative.includes('.example');

  const lines = getLines(file);

  for (const rule of SECRET_RULES) {
    let match;
    const regex = new RegExp(rule.regex);
    while ((match = regex.exec(content)) !== null) {
      let secretValue = match[0];
      
      if (rule.entropyThreshold) {
        const token = match[1] || match[0];
        if (calculateShannonEntropy(token) < rule.entropyThreshold) {
          continue;
        }
        secretValue = token;
      }

      // Filter out obvious documentation or dummy examples
      if (/example|dummy|placeholder|your_key|my_secret|12345678/i.test(secretValue) || /X{6,}/.test(secretValue)) {
        continue;
      }

      // A connection string whose password is a template placeholder holds no secret
      if (rule.type === 'db_uri' && /:\/\/[^:@\s]*:(?:\$\{|\$\(|\{\{|%s|<|\$[A-Za-z_])/.test(secretValue)) {
        continue;
      }

      const matchIndex = match.index;
      const lineNo = lineAt(content, matchIndex);
      const lineText = lines[lineNo - 1] || '';

      if (allowlist.some(rx => rx.test(secretValue) || rx.test(lineText))) {
        continue;
      }
      if (lenientFile && /dummy|placeholder|fake|example|sample/i.test(lineText)) {
        continue;
      }

      // A stock user / password pair on a compose service host is a local default, not a leaked credential
      const devDefault = rule.type === 'db_uri' && isLocalDefaultConnection(secretValue);
      const finding = {
        ruleId: rule.id,
        severity: devDefault ? 'MEDIUM' : rule.severity,
        ...(devDefault ? { confidence: 'LOW' } : {}),
        title: devDefault ? `${rule.name} (Local Development Default)` : `${rule.name} Exposed in Source`,
        file: file.relative.replace(/\\/g, '/'),
        line: lineNo,
        secretType: rule.type,
        description: `Found raw ${rule.name}. Hardcoded credentials can be exploited for unauthorized access or automated scraping.`,
        remediation: `Immediately revoke this credential, rotate it, and store it in environment variables or a Secret Manager (e.g. AWS Secrets Manager, Doppler).`
      };
      // Non-enumerable: available in memory for optional live verification, but never
      // serialized into JSON / SARIF / baseline output.
      Object.defineProperty(finding, 'rawSecret', { value: secretValue, enumerable: false });
      findings.push(finding);
    }
  }

  // SEC-011: a signing or session secret written into the code, directly or as the fallback of
  // an environment lookup. Short and low-entropy by nature, so the generic rule cannot see it.
  if (APP_SECRET_EXTS.has(file.ext) && !isTestPath(file.relative) && !/(?:\.(?:spec|test)\.[cm]?[jt]sx?|(?:^|\/)test_[^/]*\.py|_test\.py)$/i.test(file.relative.replace(/\\/g, '/'))) {
    for (const { regex: source, fallback } of APP_SECRET_PATTERNS) {
      const regex = new RegExp(source);
      let match;
      while ((match = regex.exec(content)) !== null) {
        const value = match[2];
        if (/\$\{|<|>|process\.env|^\s*$/.test(value) || /^(.)\1*$/.test(value)) continue;
        if (/example|dummy|placeholder|your[_-]|12345678/i.test(value)) continue;
        const lineNo = lineAt(content, match.index);
        const lineText = lines[lineNo - 1] || '';
        if (/^\s*(?:\/\/|#|\*)/.test(lineText)) continue;
        if (findings.some(f => f.line === lineNo)) continue; // a more specific rule already named it
        if (allowlist.some(rx => rx.test(value) || rx.test(lineText))) continue;
        const finding = {
          ruleId: 'SEC-011',
          severity: fallback ? 'MEDIUM' : 'HIGH',
          title: fallback ? 'Hardcoded Fallback for a Secret Environment Variable' : 'Hardcoded Application Secret Exposed in Source',
          file: file.relative.replace(/\\/g, '/'),
          line: lineNo,
          secretType: 'app_secret',
          description: fallback
            ? 'A secret read from the environment falls back to a literal in the code. When the variable is unset, sessions or tokens are signed with a value anyone can read.'
            : 'A session, cookie or token signing secret is written directly in the code. Anyone who can read the repository can forge sessions or tokens.',
          remediation: 'Load the secret from the environment or a secret manager and fail at startup when it is missing; rotate the value that was committed.'
        };
        Object.defineProperty(finding, 'rawSecret', { value, enumerable: false });
        findings.push(finding);
      }
    }
  }

  // Snippets are built once every secret on each line is known
  const byLine = new Map();
  for (const f of findings) {
    if (!byLine.has(f.line)) byLine.set(f.line, []);
    byLine.get(f.line).push({ value: f.rawSecret, type: f.secretType });
  }
  for (const f of findings) {
    f.snippet = redactLine(lines[f.line - 1] || '', byLine.get(f.line));
  }

  // The generic entropy rule also matches `apiKey: "sk-..."`; a provider rule that already
  // named the same value on that line says more, so the generic duplicate is dropped.
  // Anthropic keys (sk-ant-api...) also match the broader OpenAI sk- pattern: keeping that
  // duplicate would report one key twice, mislabelled, and --verify would send it to OpenAI
  // and cache the resulting 401 as the Anthropic finding's verdict too.
  return findings.filter(f => {
    if (f.secretType === 'openai_key' && findings.some(o => o.secretType === 'anthropic_key' &&
      o.line === f.line && o.rawSecret && f.rawSecret.includes(o.rawSecret))) return false;
    return f.secretType !== 'high_entropy_secret' ||
      !findings.some(o => o !== f && o.line === f.line && o.secretType !== 'high_entropy_secret' && o.rawSecret && f.rawSecret.includes(o.rawSecret));
  });
}
