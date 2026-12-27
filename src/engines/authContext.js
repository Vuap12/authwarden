import path from 'path';
import { getCode, getSkeleton, maskSource, balancedRange, isTestPath, braceBlocks, enclosingBlock } from '../utils/fileContext.js';

/**
 * Project-wide authentication context.
 *
 * Route handlers are often protected one level up (a Next.js middleware, an
 * ASP.NET fallback policy, a Spring SecurityFilterChain, an Express mount, a
 * FastAPI include_router) rather than in the handler itself. This pass finds
 * those upstream guards once per scan so the per-file route checks do not
 * report protected routes.
 *
 * Safety rules:
 *  - a guard is only recognised from identifiers in real code: decisions run on
 *    the "skeleton" view (comments and literal contents removed), so a word in
 *    a string or a comment can never make a route look protected;
 *  - a guard must be shown to *apply* to the route (matcher, prefix, module,
 *    security matcher). When that cannot be decided, the route is "unknown",
 *    never "protected".
 */

/**
 * Identifier that names an authentication / authorisation guard.
 * Deliberately excludes generic words such as "session", "token", "csrf" or
 * "protection" on their own: express-session, csrfProtection and a variable
 * called `author` are not authentication.
 */
export const AUTH_IDENT = new RegExp([
  '\\b(?:require|ensure|verify|check|is|has|must|needs?|with|only)_?(?:auth\\w*|login|logged\\w*|user|admin\\w*|token|jwt|session|role\\w*|signed\\w*|perm\\w*|scope\\w*|access\\w*|api_?key|member\\w*|owner\\w*|org\\w*|platform\\w*)\\b',
  // validateUser is usually an input validator; validateToken / validateSession are auth
  '\\bvalidate_?(?:auth\\w*|token|jwt|session|api_?key|access_?token|id_?token)\\b',
  '\\bauthenticat\\w*',
  '\\bauthoriz\\w*',
  '\\bauth(?:n|z)?(?:Middleware|Guard|Required|Check|Handler|Filter)?\\b',
  '\\b(?:jwt|token|bearer|basic|api_?key|admin|role|permission|access)_?(?:auth\\w*|guard|check|required|only|middleware)\\b',
  // express-session's `sessionMiddleware` only loads a session; it rejects nobody
  '\\bsession_?(?:auth\\w*|guard|check|required|only)\\b',
  '\\bprotect(?:ed|Route)?\\b',
  '\\bguard\\b',
  '\\b\\w*AuthGuard\\b',
  '\\badminOnly\\b',
  // restrictTo('admin') / andRestrictToSelf (Express tutorial idiom)
  '\\b(?:and)?restrict_?to\\w*',
  '\\blogin_?required\\b',
  '\\bdeny(?:All|Access)\\b',
  '\\bexpressjwt\\b',
  '\\bclerkMiddleware\\b',
  // withAuth(handler), withApiAuthRequired(handler), withPageAuthRequired(...)
  '\\bwith\\w*Auth(?!or)\\w*\\b',
  '\\brequiresAuth\\b',
  '\\bget_current\\w*',
  '\\bpassport\\.authenticate\\b'
].join('|'), 'i');

// Kept under its old name for callers written against earlier versions
export const UPSTREAM_AUTH_MIDDLEWARE = AUTH_IDENT;

/**
 * Things that look like auth but explicitly do not reject anyone. Tested on
 * the code view because some of them are only distinguishable by a string.
 *   auth.optional, optionalAuth, { config: { auth: false } }, body('x').isJWT(),
 *   passport.authenticate('session') (restores a session, never rejects)
 */
export const NON_ENFORCING = /optional|\bensure_?(?:logged_?out|not_?logged_?in|guest|anonymous)\w*|\bguest_?only\b|\bredirect_?if_?auth\w*|\bauth\s*:\s*false\b|\bauthRequired\s*:\s*false\b|\bcredentialsRequired\s*:\s*false\b|\.isJWT\s*\(|\bpassport\.authenticate\s*\(\s*['"]session['"]\s*\)|\bpassport\.authenticate\s*\([^)]*['"]anonymous['"]|\bpassport\.session\s*\(|\bclerkMiddleware\s*\(|\b(?:is_?)?not_?authenticated\b|\bis_?guest\b|\bpassport\.authenticate\s*\(\s*['"](?:local|login|signin|sign-in|signup|sign-up|register)[\w-]*['"]/i;

/* ─────────────────────── does a function body enforce auth? ─────────────────────── */

// A call that rejects the request by itself: requireUser(), requireRole(req, 'admin'), auth.protect()
// Deliberately narrow: validateUserInput(), authorizePayment(), checkUserExists() and ensureUser(email) are not auth.
const ENFORCING_CALL = new RegExp([
  '\\b(?:require|ensure|assert|must|protect|deny)_?(?:auth\\w*|login|logged_?in|user|users|admin|admins|token|jwt|session|roles?|signed_?in|perms?|permissions?|scopes?|access|api_?key|member(?:ship)?|owner(?:ship)?|caller|identity|id_?token)\\s*\\(',
  '\\bcheck_?(?:auth\\w*|login|logged_?in|admin|token|jwt|session|roles?|perms?|permissions?|scopes?|access|api_?key)\\s*\\(',
  '\\b(?:authenticate|authorize)(?:_?(?:request|user|caller|token|jwt|admin|roles?|access))?\\s*\\(',
  '\\.protect\\s*\\(', '\\bredirectToSignIn\\s*\\('
].join('|'), 'gi');
// Calls that throw when the credential is bad: they enforce only if the error is not swallowed by a try/catch
const VERIFY_CALL = /\bverify_?(?:auth\w*|token|jwt|session|id_?token|access_?token|request)\s*\(|\bjwt\.verify\s*\(|\bjwtVerify\s*\(|\bverifyIdToken\s*\(/gi;

// Reads who the caller is
const AUTH_CALL = new RegExp('(?:' + AUTH_IDENT.source + ')[\\w.]*\\s*\\(', 'i');
export const IDENTITY_CALL = /\b(?:getServerSession|getToken|getSession|currentUser|getUser|getCurrentUser|getAuth|getClaims|getUserFromToken|getLoginSession|validateSession|validateRequest|verifySession)\s*\(|\bsupabase\.auth\.get(?:User|Session|Claims)\s*\(|\bjwt\.verify\s*\(|\bjwtVerify\s*\(|\bverifyIdToken\s*\(/;
const IDENTITY_REF = /\b(?:req|request|ctx|context)\.(?:user|auth|isAuthenticated|oidc|session\??\.(?:user\w*|uid|passport|loggedin|loggedIn|isLoggedIn|authenticated|isAuthenticated))\b|\bsession\??\.(?:isLoggedIn|loggedIn|loggedin|isAuthenticated|authenticated|userId|user_id|uid)\b|\bctx\.state\.user\b|\breq\.isAuthenticated\s*\(|\bsession\??\.user\b|\bUser\.Identity\b|\bClaimsPrincipal\b|\bHttpContext\.User\b/;
// A raw credential (header / cookie). Its mere presence proves nothing; comparing it to a secret does.
const CREDENTIAL_REF = /\b(?:req|request)\.headers\.authorization\b|headers(?:\(\))?\.get\(\s*['"](?:authorization|x-api-key)['"]|headers\[\s*['"](?:authorization|x-api-key)['"]\s*\]|cookies\.get\(\s*['"][^'"]*(?:session|token|auth|jwt|sid)[^'"]*['"]/i;
const HEADER_CREDENTIAL = CREDENTIAL_REF;
// What a branch does when it turns the request away (return next() passes the request on)
const REJECTION = /\breturn\b(?!\s+next\s*\(\s*\))|\bthrow\b|\bredirect\w*\s*\(|\b40[13]\b|\bnext\s*\(\s*\w|\b(?:unauthorized|forbidden|notFound)\s*\(/;
// A rejection that also stops the handler: res.status(401).json() without return lets the code below run
const TERMINATING = /\breturn\b(?!\s+next\s*\(\s*\))|\bthrow\b|\bredirect\w*\s*\(|\b(?:unauthorized|forbidden|notFound)\s*\(/;
// Unmistakably turning the caller away (used for the statement after a positive check, and for else branches)
const STRONG_REJECTION = /\b40[13]\b|\bthrow\b|\bredirect\w*\s*\(|\b(?:unauthorized|forbidden)\s*\(|\bnext\s*\(\s*(?:new\s+\w*Error|err\w*)\b/;
// A lookup of some *other* record is not the caller: getUser(params.id), getUser(email), ensureUser(email)
export const LOOKUP_ARGS = /\b(?:params|query|body|searchParams|args|input|data|email|username|userName|name|payload|values|form|uid|targetUid|targetId|json|formData)\b|\bid\b|Id\b/;

// getUser(await req.json()): the caller picks the record
const REQUEST_DATA = /\(\s*(?:await\s+)?[\w$.]+\.\s*(?:json|formData)\s*\(/;

/** Identifiers that hold the caller's identity: const session = await auth(); const { userId } = auth(); */
export function identityVariables(skel) {
  const vars = new Set();
  // const user: User | null = await getUser(token) — a TypeScript annotation may sit between name and =
  const re = /\b(?:const|let|var)\s+(\{[^=;]*\}|[A-Za-z_$][\w$]*)(?:\s*:\s*[^=;\n]+?)?\s*=(?![=>])\s*(?:await\s+)?([^;\n]*)/g;
  for (const m of skel.matchAll(re)) {
    const rhs = m[2];
    // getAuth().getUser(uid): any call in the chain that is given a record key makes it a lookup
    const lookup = [...rhs.matchAll(/[\w$.]+\s*\(([^()]*)\)/g)].some(c => LOOKUP_ARGS.test(c[1])) || REQUEST_DATA.test(rhs);
    const isIdentity = (IDENTITY_CALL.test(rhs) || AUTH_CALL.test(rhs) || IDENTITY_REF.test(rhs)) && !lookup;
    if (!isIdentity) continue;
    for (const id of patternBindings(m[1])) vars.add(id);
  }
  // let session; ... session = await auth(): empty until the caller is known
  for (const m of skel.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\s*=(?![=>])\s*await\s+([^;\n]*)/g)) {
    if (vars.has(m[1]) || !(IDENTITY_CALL.test(m[2]) || AUTH_CALL.test(m[2]))) continue;
    if (REQUEST_DATA.test(m[2]) || [...m[2].matchAll(/[\w$.]+\s*\(([^()]*)\)/g)].some(c => LOOKUP_ARGS.test(c[1]))) continue;
    if (new RegExp(`\\blet\\s+${m[1].replace(/\$/g, '\\$')}\\s*(?::[^=;\\n]+(?:<[^;\\n]*>)?)?\\s*(?:=\\s*(?:null|undefined)\\s*)?(?:;|\\n)`).test(skel)) vars.add(m[1]);
  }
  return vars;
}

/** Splits at top-level commas (outside (), [], {}). */
function splitTopLevel(text) {
  const parts = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) { parts.push(text.slice(from, i)); from = i + 1; }
  }
  parts.push(text.slice(from));
  return parts.map(p => p.trim()).filter(Boolean);
}

/** Index of the first top-level ':' or '=' (property separator or default), or -1. */
function topLevelIndex(text, chars) {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (depth === 0 && chars.includes(ch)) return i;
  }
  return -1;
}

/**
 * Names a declaration binds. In `{ data: { user } }` only `user` is bound; `data` is a
 * property key, so a later `if (!data)` about some other value is not an identity check.
 */
export function patternBindings(pattern) {
  const text = String(pattern || '').trim();
  const open = text[0];
  if (open !== '{' && open !== '[') {
    const name = text.match(/^(?:\.\.\.)?\s*([A-Za-z_$][\w$]*)/);
    return name ? [name[1]] : [];
  }
  const [, close] = balancedRange(text, 0);
  const inner = text.slice(1, close);
  const names = [];
  for (let part of splitTopLevel(inner)) {
    if (open === '{' && !part.startsWith('...')) {
      const sep = topLevelIndex(part, ':=');
      if (sep !== -1 && part[sep] === ':') { names.push(...patternBindings(part.slice(sep + 1))); continue; }
      if (sep !== -1) part = part.slice(0, sep); // { user = null }
    } else if (open === '[') {
      const eq = topLevelIndex(part, '=');
      if (eq !== -1) part = part.slice(0, eq);
    }
    names.push(...patternBindings(part.replace(/^\.\.\./, '')));
  }
  return names;
}

/** [start, end] of try blocks whose catch swallows the error (no rethrow, no rejection). */
export function swallowingTries(skel, stops = REJECTION) {
  const out = [];
  for (const m of skel.matchAll(/\btry\s*\{/g)) {
    const [o, c] = balancedRange(skel, m.index + m[0].length - 1);
    const after = skel.slice(c + 1, c + 200).match(/^\s*catch\s*(?:\([^)]*\))?\s*\{/);
    if (!after) continue;
    const catchOpen = c + 1 + after[0].length - 1;
    const [, catchClose] = balancedRange(skel, catchOpen);
    if (!stops.test(skel.slice(catchOpen, catchClose + 1))) out.push([o, c]);
  }
  return out;
}

// Credential-exchange endpoints (login/signin/token) call authenticate(...) to verify user credentials, not to gate a protected route
const CREDENTIAL_ENDPOINT_PATH = /(?:^|\/)(?:auth\/)?(?:login|signin|sign-in|log-in|token)(?:\/|$)/i;

/** A call in the body that rejects on its own: not swallowed by a try/catch, not a lookup by email / id. */
function hasEnforcingCall(skel, options = {}) {
  let tries = null;
  const swallowed = (i) => (tries || (tries = options.swallowed || swallowingTries(skel, options.stops))).some(([o, c]) => o < i && i < c);
  const ignoreAuthenticate = Boolean(options?.routePath && CREDENTIAL_ENDPOINT_PATH.test(options.routePath));
  const argsOf = (m) => {
    const open = m.index + m[0].length - 1;
    return skel.slice(open + 1, balancedRange(skel, open)[1]);
  };
  for (const re of [ENFORCING_CALL, VERIFY_CALL]) {
    re.lastIndex = 0;
    for (const m of skel.matchAll(re)) {
      if (swallowed(m.index)) continue;
      if (ignoreAuthenticate && /\bauthenticate\b/i.test(m[0])) continue;
      // oauthController.authorize(params) starts a sign-in
      if (/^authorize\b/i.test(m[0]) && /(?:oauth|oidc|saml|sso)\w*\s*\.\s*$/i.test(skel.slice(Math.max(0, m.index - 60), m.index))) continue;
      const args = argsOf(m);
      if (re === ENFORCING_CALL && LOOKUP_ARGS.test(args)) continue;
      if (re === VERIFY_CALL) {
        // jwt.verify(token, key, (err, user) => { ... }): never throws; the callback has to reject on err
        const cb = args.search(/=>|\bfunction\b/);
        if (cb !== -1 && !(/\bif\s*\(\s*\w*err/.test(args.slice(cb)) && STRONG_REJECTION.test(args.slice(cb)))) continue;
        // verifyIdToken(t).then(...).catch(log): the failure is swallowed by the promise chain
        const close = m.index + m[0].length - 1 + args.length + 1;
        const tail = skel.slice(close + 1, close + 400);
        const chain = tail.match(/^(?:\s*\.\s*(?:then|catch|finally)\s*\((?:[^()]|\([^()]*\))*\))+/);
        if (chain && /\.\s*catch\s*\(/.test(chain[0])) {
          const catchBody = chain[0].slice(chain[0].search(/\.\s*catch\s*\(/));
          if (!STRONG_REJECTION.test(catchBody) && !/\bthrow\b/.test(catchBody)) continue;
        }
      }
      return true;
    }
  }
  return false;
}

const SECRET_ENV = '(?:process\\.)?env\\.\\w*(?:SECRET|TOKEN|PASSWORD|API_?KEY|_KEY)\\w*';
/** Matches a request value that differs from a secret of the environment, or from a variable or `Bearer ${...}` holding one. */
export function secretMismatch(codeText) {
  const names = [...codeText.matchAll(new RegExp(`\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*${SECRET_ENV}\\s*(?:;|\\n)`, 'g'))].map(m => m[1].replace(/\$/g, '\\$'));
  const plain = `(?:${[SECRET_ENV, ...names].join('|')})(?![\\w$])`;
  const secret = `(?:${plain}|\`[^\`$]*\\$\\{\\s*${plain}\\s*\\}\`)`;
  const value = `(?!undefined\\b|null\\b|true\\b|false\\b|(?:process\\.)?env\\.)[A-Za-z_$](?:[\\w$.?]|\\(\\s*['"][\\w-]+['"]\\s*\\)|\\[\\s*['"][\\w-]+['"]\\s*\\])*`;
  return new RegExp(`^\\s*(?:${value}\\s*!==?\\s*${secret}|${secret}\\s*!==?\\s*${value})\\s*$`);
}

// Turning somebody away for who they are, or for a credential they did not show
const AUTH_REFUSAL = /\b40[13]\b|unauthori[sz]ed|unauthenticated|forbidden|not\s+(?:logged|signed)\s+in|\bredirect\w*\s*\(/i;
const AUTH_CONDITION = /token|api_?key|credential|auth|session|user|secret|signature|jwt|\bkey\b/i;

/**
 * What a branch for anonymous callers does on every path. A nested `if` without an `else` may not run,
 * so its throw or return is blanked unless it refuses the caller for a missing credential:
 *   if (!session) { const { success } = await limit(ip); if (!success) throw new Error('Too many requests'); }
 * lets everyone below the limit through. Same length as the input.
 */
export function surely(skel, codeText = skel) {
  let out = skel;
  for (const m of skel.matchAll(/\bif\s*\(/g)) {
    const [o, c] = balancedRange(skel, m.index + m[0].length - 1);
    let k = c + 1;
    while (/\s/.test(skel[k] || '')) k++;
    const end = skel[k] === '{' ? balancedRange(skel, k)[1] + 1 : (() => { const at = skel.slice(k).search(/;|\n/); return at === -1 ? skel.length : k + at + 1; })();
    if (/^\s*else\b/.test(skel.slice(end, end + 200))) continue;
    if (AUTH_CONDITION.test(skel.slice(o, c + 1)) || AUTH_REFUSAL.test(codeText.slice(k, end))) continue;
    out = out.slice(0, k) + out.slice(k, end).replace(/[^\n{}]/g, ' ') + out.slice(end);
  }
  return out;
}

/**
 * True when a function body enforces auth:
 *  - it calls something that rejects on its own (not inside a try/catch that swallows the error), or
 *  - an `if` whose condition says the caller is NOT allowed (!session, user == null, role !== 'admin',
 *    a credential compared with a secret) turns the request away.
 * Reading the caller in a positive branch (if (session) { personalise }), checking only that a
 * token is present, or rejecting for an unrelated reason does not count.
 *   skel: skeleton slice of the body; codeText: the same slice of the code view
 *   options.stops: what counts as turning the caller away (a helper has to throw: its `return` only
 *   goes back to the caller); options.identities: more variables that hold the caller's identity;
 *   options.swallowed: try ranges whose errors are dropped, when the body given is only a part
 */
export function bodyEnforces(skel, codeText = skel, extraAuth = null, options = {}) {
  if (hasEnforcingCall(skel, options) || Boolean(extraAuth && extraAuth.test(skel))) return true;
  const vars = new Set([...identityVariables(skel), ...(options.identities || [])]);
  const names = [...vars].map(v => v.replace(/\$/g, '\\$'));
  const subject = '(?:' + [
    ...(names.length ? [`(?<![\\w$.])(?:${names.join('|')})(?![\\w$])`] : []),
    IDENTITY_REF.source,
    '\\bauth\\s*\\(\\s*\\)',
    '\\b(?:getServerSession|getSession|getCurrentUser|currentUser|getUser)\\s*\\([^)]*\\)'
  ].join('|') + ')';
  // !session, !(await auth()), !session?.user, !isAdmin(user), user == null, session.user.role !== 'admin'
  const negative = new RegExp([
    `!\\s*\\(?\\s*(?:await\\s+)?${subject}`,
    `!\\s*[\\w$.]+\\s*\\(\\s*[^)]*${subject}`,
    `${subject}[\\w$.?\\[\\]'"]*\\s*===?\\s*(?:null|undefined|false)\\b`,
    `${subject}[\\w$.?\\[\\]'"]*\\s*!==?\\s*(?!null\\b|undefined\\b)\\S`
  ].join('|'));
  // token !== process.env.INTERNAL_API_KEY: a value of the request against a secret of the environment
  // (alone, or next to other reasons to refuse: !secret || header !== `Bearer ${secret}`)
  let mismatch = null;
  const secretCompared = (condCode) => /env\.|!==?/.test(condCode) && !condCode.includes('&&') &&
    condCode.slice(1, -1).split('||').some(part => (mismatch = mismatch || secretMismatch(codeText)).test(part));
  const credentialCompared = (condCode) => CREDENTIAL_REF.test(condCode) && /!==?|===?/.test(condCode) && !/===?\s*(?:null|undefined)\b/.test(condCode);

  const positive = new RegExp(subject);
  const rejects = options.stops || STRONG_REJECTION;
  for (const m of skel.matchAll(/\bif\s*\(/g)) {
    const [o, c] = balancedRange(skel, m.index + m[0].length - 1);
    const condSkel = skel.slice(o, c + 1);
    const condCode = codeText.slice(o, c + 1);
    let k = c + 1;
    while (/\s/.test(skel[k] || '')) k++;
    const braced = skel[k] === '{';
    const consEnd = braced ? balancedRange(skel, k)[1] + 1 : (() => { const r = skel.slice(k).search(/;|\n/); return r === -1 ? skel.length : k + r + 1; })();
    const consequent = surely(skel.slice(k, consEnd), codeText.slice(k, consEnd));
    if (secretCompared(condCode) && !options.stops && TERMINATING.test(consequent) && (STRONG_REJECTION.test(consequent) || /\bunauthori[sz]ed\b/i.test(codeText.slice(k, consEnd)))) return true;
    if (negative.test(condSkel) || credentialCompared(condCode)) {
      // if (!session) return 401 — the branch has to stop the handler, not just set a status
      if (options.stops ? options.stops.test(consequent) : TERMINATING.test(consequent) && (STRONG_REJECTION.test(consequent) || /\breturn\b/.test(consequent))) return true;
      continue;
    }
    // Positive form from the docs: if (req.auth) return data; return 401   |   if (session) {...} else { 401 }
    if (!positive.test(condSkel) || /&&|\|\|/.test(condSkel)) continue;
    let r = consEnd;
    while (/\s/.test(skel[r] || '')) r++;
    if (/^else\b/.test(skel.slice(r, r + 5))) {
      let e = r + 4;
      while (/\s/.test(skel[e] || '')) e++;
      const elseBody = skel[e] === '{' ? skel.slice(e, balancedRange(skel, e)[1] + 1) : skel.slice(e, e + 300).split(/;|\n/)[0];
      if (rejects.test(elseBody) && !/^if\b/.test(skel.slice(e, e + 3))) return true;
      continue;
    }
    // The positive branch must end the handler, and the very next statement must reject
    if (!/\breturn\b/.test(consequent) && !/\bnext\s*\(\s*\)/.test(consequent)) continue;
    const nextStmt = skel.slice(r, r + 400).split(/;\s*(?:\n|$)|\n\s*\n/)[0];
    if (rejects.test(nextStmt)) return true;
  }
  // assert(session) / invariant(user, ...)
  for (const m of skel.matchAll(/\b(?:assert|invariant)\s*\(/g)) {
    const [o, c] = balancedRange(skel, m.index + m[0].length - 1);
    if (new RegExp(subject).test(skel.slice(o, c + 1))) return true;
  }
  return false;
}

const JS_EXTS = new Set(['.js', '.ts', '.mjs', '.cjs']);
const rel = (file) => file.relative.replace(/\\/g, '/');

/** Directory of the nearest project root above a file ('' when there is none). */
function projectDirOf(relPath, projectDirs) {
  let best = '';
  for (const dir of projectDirs) {
    if (dir === '' || relPath.startsWith(dir + '/')) {
      if (dir.length >= best.length) best = dir;
    }
  }
  return best;
}

const dirOf = (relPath) => {
  const d = path.posix.dirname(relPath);
  return d === '.' ? '' : d;
};

/** True when a prefix (Express style, with optional trailing * wildcard) covers a path. Express paths are case-insensitive. */
export function prefixCovers(prefix, routePath, { caseInsensitive = false } = {}) {
  let p = String(prefix).replace(/\/?\*+$/, '').replace(/\/$/, '');
  let r = String(routePath);
  if (caseInsensitive) { p = p.toLowerCase(); r = r.toLowerCase(); }
  if (p === '') return true;
  return r === p || r.startsWith(p + '/');
}

/**
 * True when one middleware argument (skeleton text + code text) rejects unauthenticated requests.
 *  - inline functions are judged by what they do, not by the words they contain
 *  - Fastify route options count only through their hook keys (onRequest, preHandler, ...)
 *  - optional / disabled forms (NON_ENFORCING) never count
 */
export function guardArgEnforces(skel, codeText, isAuthName, extraAuth = null, localFunction = null) {
  const t = skel.trim();
  if (!t || NON_ENFORCING.test(codeText)) return false;
  // A middleware declared in the same file is judged by what its body does, not by its name
  if (localFunction && /^[A-Za-z_$][\w$]*$/.test(t)) {
    const fn = localFunction(t);
    if (fn) return bodyEnforces(fn.skel, fn.code, extraAuth);
  }
  if (/^(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/.test(t)) {
    return bodyEnforces(skel, codeText, extraAuth);
  }
  if (t.startsWith('{')) {
    const hooks = [...t.matchAll(/\b(?:onRequest|preHandler|preValidation|preParsing|beforeHandler)\s*:\s*(\[[^\]]*\]|[\w$.]+(?:\s*\([^()]*\))?)/g)].map(m => m[1]);
    return hooks.some(h => isAuthName(h));
  }
  return isAuthName(skel);
}

/** Paths exempted by express-unless: expressjwt(...).unless({ path: ['/login'] }). null when there is no .unless. */
export function unlessPaths(codeText) {
  const at = codeText.search(/\.unless\s*\(/);
  if (at === -1) return null;
  const rest = codeText.slice(at);
  const paths = [...rest.matchAll(/(?:url\s*:\s*)?['"`](\/[^'"`]*)['"`]/g)].map(m => m[1]);
  // A regex or computed path cannot be evaluated: treat every route as possibly exempt
  const unresolved = /\/[^/\s'"`][^/\n]*\/[gimsuy]*\s*[,\]]|path\s*:\s*[A-Za-z_$]|\bcustom\s*:|\bext\s*:|\buseOriginalUrl\s*:\s*false/.test(rest);
  // .unless({ method: ['GET', 'OPTIONS'] }): those methods skip the guard on every path
  const methodList = (rest.match(/\bmethods?\s*:\s*(\[[^\]]*\]|['"`]\w+['"`])/) || [])[1] || '';
  const methods = [...methodList.matchAll(/['"`](\w+)['"`]/g)].map(x => x[1].toUpperCase());
  return { paths: paths.filter(p => !methods.includes(p.replace('/', '').toUpperCase())), unresolved, methods };
}

/* ───────────────────────────── Express ───────────────────────────── */

/**
 * Router modules mounted behind auth in another file:
 *   app.use(requireAuth); app.use(adminRouter);
 *   app.use('/admin', requireAuth, adminRouter);
 * A module counts as guarded only when *every* mount of it is guarded.
 * Also records which imported names are router modules (so `app.use(auth)`
 * where `auth` is the login router is not mistaken for a guard) and the mount
 * prefix when every mount uses the same literal one.
 */
function collectExpressMounts(files, isAuthName) {
  const mounts = new Map(); // target -> [{ guarded, evidence, prefix }]
  const routerVars = new Map(); // file -> Set(local names bound to router modules)
  const byRel = new Map(files.map(f => [rel(f), f]));
  const resolve = (fromRel, spec) => {
    const base = path.posix.normalize(path.posix.join(path.posix.dirname(fromRel), spec));
    return [base, base + '.js', base + '.ts', base + '.mjs', base + '.cjs', base + '/index.js', base + '/index.ts'].find(c => byRel.has(c)) || null;
  };
  const isRouterModule = (target, spec) => {
    if (!target) return /route|router|controller|(?:^|\/)api(?:\/|$)/i.test(spec);
    const code = getCode(byRel.get(target)) || '';
    return /\bRouter\s*\(|\b(?:router|app|routes)\.(?:get|post|put|delete|patch|route|use)\s*\(/.test(code);
  };

  for (const file of files) {
    if (!JS_EXTS.has(file.ext)) continue;
    const code = getCode(file);
    if (!code || !code.includes('.use(')) continue;
    const skeleton = getSkeleton(file);
    const fromRel = rel(file);

    const imports = new Map(); // var -> { spec, target, router }
    const addImport = (v, spec) => {
      const target = resolve(fromRel, spec);
      imports.set(v, { spec, target, router: isRouterModule(target, spec) });
    };
    for (const m of code.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*require\(\s*['"](\.[^'"]+)['"]\s*\)/g)) addImport(m[1], m[2]);
    for (const m of code.matchAll(/\bimport\s+(\w+)\s+from\s+['"](\.[^'"]+)['"]/g)) addImport(m[1], m[2]);
    const routers = new Set([...imports].filter(([, i]) => i.router).map(([v]) => v));
    routerVars.set(fromRel, routers);
    const inlineRequire = /\.use\s*\([^)]*\brequire\(\s*['"]\./.test(code);
    if (routers.size === 0 && !inlineRequire) continue;

    // receiver.use(auth) guards later mounts on that receiver, inside the same block only
    let blocks = null;
    const scopeOf = (index) => enclosingBlock(blocks || (blocks = braceBlocks(skeleton)), index, skeleton.length);
    const inScope = (g, index) => g.scope[0] < index && index < g.scope[1];
    const receiverGuards = [];
    const prefixGuards = [];
    const localMounts = new Map(); // local router variable -> mount records made on it in this file
    const joinPrefix = (a, b) => ((a || '').replace(/\/$/, '') + (b || '')) || null;
    /** Variable a use() call belongs to: its receiver, or the variable a Router().use().use() chain is assigned to. */
    const ownerOf = (m) => {
      if (m[1]) return m[1];
      const stmt = skeleton.slice(Math.max(0, m.index - 600), m.index);
      const start = Math.max(stmt.lastIndexOf(';'), stmt.lastIndexOf('}\n'));
      const head = stmt.slice(start + 1);
      return (head.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/) || [])[1] || (/\bexport\s+default\b|\bmodule\.exports\s*=/.test(head) ? '(default)' : ')');
    };
    for (const m of skeleton.matchAll(/(?:\b([A-Za-z_$][\w$]*)|\))\s*\.\s*use\s*\(/g)) {
      const receiver = ownerOf(m);
      const globalGuard = receiverGuards.some(g => g.receiver === receiver && inScope(g, m.index));
      const [open, close] = balancedRange(skeleton, m.index + m[0].length - 1);
      const args = skeleton.slice(open + 1, close);
      const argsCode = code.slice(open + 1, close);
      const prefix = (argsCode.match(/^\s*(['"`])([^'"`]*)\1\s*,/) || [])[2] ?? null;
      const mounted = [...routers].filter(v => new RegExp('(?:^|[^\\w$.])' + v + '(?![\\w$])').test(args)).map(v => imports.get(v).target);
      // app.use('/v1', require('./routes/admin')) mounts a router without naming it
      for (const r of argsCode.matchAll(/\brequire\(\s*['"](\.[^'"]+)['"]\s*\)/g)) {
        const target = resolve(fromRel, r[1]);
        if (target && isRouterModule(target, r[1])) mounted.push(target);
      }
      let rest = args;
      routers.forEach(v => { rest = rest.replace(new RegExp('(?:^|(?<=[^\\w$.]))' + v + '(?![\\w$])', 'g'), ''); });
      rest = rest.replace(/\brequire\s*\([^)]*\)/g, '');
      const inline = isAuthName(rest) && !NON_ENFORCING.test(argsCode) && unlessPaths(argsCode) === null &&
        !/^\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*=>)/.test(rest);
      // A router built in this file and mounted again: Router().use('/api', api) adds its prefix
      // (and any guard) to everything already mounted on `api`.
      let remounted = false;
      for (const [v, records] of localMounts) {
        if (v === receiver || !new RegExp('(?:^|[^\\w$.])' + v.replace(/[$()]/g, '\\$&') + '(?![\\w$])').test(args)) continue;
        remounted = true;
        for (const r of records) {
          r.prefix = joinPrefix(prefix, r.prefix);
          if ((inline || globalGuard) && !r.guarded) { r.guarded = true; r.evidence = `auth middleware where the router is mounted (${fromRel})`; }
        }
        if (!localMounts.has(receiver)) localMounts.set(receiver, []);
        localMounts.get(receiver).push(...records);
      }
      if (remounted) continue;
      if (mounted.length === 0) {
        const enforces = guardArgEnforces(args, argsCode, isAuthName) && unlessPaths(argsCode) === null;
        if (!enforces) continue;
        if (prefix === null && !/^\s*[[/]/.test(args)) receiverGuards.push({ receiver, scope: scopeOf(m.index) });
        else if (prefix !== null) prefixGuards.push({ prefix, receiver, scope: scopeOf(m.index) });
        continue;
      }
      for (const target of mounted) {
        if (!target) continue;
        const byPrefix = prefix !== null && prefixGuards.some(g => g.receiver === receiver && inScope(g, m.index) && prefixCovers(g.prefix, prefix, { caseInsensitive: true }));
        if (!mounts.has(target)) mounts.set(target, []);
        const record = {
          guarded: inline || globalGuard || byPrefix,
          prefix,
          from: fromRel,
          evidence: inline ? `auth middleware where the router is mounted (${fromRel})`
            : byPrefix ? `app.use('${prefix}', auth) before the router is mounted (${fromRel})`
            : `app.use(auth) before the router is mounted (${fromRel})`
        };
        mounts.get(target).push(record);
        if (!localMounts.has(receiver)) localMounts.set(receiver, []);
        localMounts.get(receiver).push(record);
      }
    }

    // [{ path: '/auth', route: authRoute }, ...].forEach((r) => router.use(r.path, r.route))
    const loopMount = skeleton.match(/\.use\s*\(\s*([A-Za-z_$][\w$]*)\.path\s*,\s*\1\.([A-Za-z_$][\w$]*)\s*\)/);
    if (loopMount) {
      const entry = new RegExp(`\\{\\s*path\\s*:\\s*['"]([^'"]*)['"]\\s*,\\s*${loopMount[2]}\\s*:\\s*([A-Za-z_$][\\w$]*)\\s*,?\\s*\\}`, 'g');
      for (const e of code.matchAll(entry)) {
        const target = routers.has(e[2]) ? imports.get(e[2]).target : null;
        if (!target) continue;
        if (!mounts.has(target)) mounts.set(target, []);
        mounts.get(target).push({ guarded: false, prefix: e[1], from: fromRel, evidence: '' });
      }
    }
  }

  // A router file mounted by another router file inherits that file's own prefix and guard:
  // app.use('/v1', routes) + router.use('/auth', authRoute) -> /v1/auth
  const guards = new Map();
  const prefixes = new Map();
  const resolved = new Map(); // target -> { prefix, guard }
  const resolveMount = (target, seen = new Set()) => {
    if (resolved.has(target)) return resolved.get(target);
    const out = { prefix: '', guard: null };
    const list = mounts.get(target);
    if (!list || list.length === 0 || seen.has(target)) return out;
    seen.add(target);
    const sameParent = list.every(x => x.from === list[0].from) && list[0].from !== target;
    const parent = sameParent ? resolveMount(list[0].from, seen) : { prefix: '', guard: null };
    const p = list[0].prefix;
    const own = list.every(x => x.prefix === p) ? (p && p !== '/' ? p.replace(/\/$/, '') : '') : null;
    out.prefix = own === null ? '' : parent.prefix + own;
    out.guard = list.every(x => x.guarded) ? list[0].evidence : parent.guard;
    resolved.set(target, out);
    return out;
  };
  for (const target of mounts.keys()) {
    const r = resolveMount(target);
    if (r.guard) guards.set(target, r.guard);
    if (r.prefix) prefixes.set(target, r.prefix);
  }
  return { guards, prefixes, routerVars, rateLimits: collectExpressRateLimits(files) };
}

/** app.use(limiter) / app.use('/v1/auth', authLimiter) anywhere in the project: { global, prefixes }. */
function collectExpressRateLimits(files) {
  const out = { global: false, prefixes: [] };
  for (const file of files) {
    if (!JS_EXTS.has(file.ext)) continue;
    const code = getCode(file);
    if (!code || !/\.use\s*\(/.test(code) || !/rate_?limit|limiter|throttle|slowdown/i.test(code)) continue;
    const skeleton = getSkeleton(file);
    for (const m of skeleton.matchAll(/\.use\s*\(/g)) {
      const [open, close] = balancedRange(skeleton, m.index + m[0].length - 1);
      if (!/rate_?limit|limiter|throttle|slowdown/i.test(skeleton.slice(open + 1, close))) continue;
      const prefix = (code.slice(open + 1, close).match(/^\s*(['"`])([^'"`]*)\1\s*,/) || [])[2];
      if (prefix && prefix !== '/') out.prefixes.push(prefix);
      else out.global = true;
    }
  }
  return out;
}

/* ───────────────────────────── Next.js ───────────────────────────── */

const NEXT_MIDDLEWARE_FILE = /(?:^|\/)(?:src\/)?(?:middleware|proxy)\.(?:ts|js|mjs)$/;
const NEXT_IDENTITY = /\bgetToken\b|\bgetServerSession\b|\bupdateSession\b|\bgetSession\b|\bgetUser\b|\bjwtVerify\b|\bjwt\.verify\b/;
// Something in the middleware actually turns a request away (a rewrite alone is routing, not auth)
const NEXT_ENFORCE = /\bredirect\w*\s*\(|\b40[13]\b|\.protect\s*\(|\bredirectToSignIn\b|\bunauthorized\s*\(|\bforbidden\s*\(/;
const NEXT_EXEMPT_BRANCH = /^\s*\{?\s*return\s*(?:NextResponse\.next\s*\(\s*\)|undefined|null)?\s*;?\s*\}?\s*$/;

/**
 * null when the file is not an auth middleware, otherwise
 *   { gates, exempts, unclassified }
 * gates   - paths the middleware enforces auth on (if (isProtected(req)) auth.protect())
 * exempts - paths it lets through untouched (if (pathname.startsWith('/api/public')) return NextResponse.next())
 * unclassified - path conditions whose effect could not be read
 */
function analyseNextMiddleware(code, skeleton, extraAuth) {
  // next-auth v4: export { default } from 'next-auth/middleware' — the library enforces
  const reexport = /export\s*\{\s*default\b[^}]*\}\s*from\s*['"]next-auth\/middleware['"]/.test(code);
  const withAuth = /\bwithAuth\s*\(/.test(skeleton);
  if (!reexport && !withAuth) {
    const identity = AUTH_IDENT.test(skeleton) || NEXT_IDENTITY.test(skeleton) || HEADER_CREDENTIAL.test(code) ||
      Boolean(extraAuth && extraAuth.test(skeleton));
    if (!identity || !NEXT_ENFORCE.test(skeleton)) return null;
  }

  // createRouteMatcher([...]) assigned to a name: name -> patterns
  const routeMatchers = new Map();
  for (const m of skeleton.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*createRouteMatcher\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    routeMatchers.set(m[1], [...code.slice(o, c).matchAll(/['"`]([^'"`]+)['"`]/g)].map(x => x[1]));
  }

  // const PUBLIC = ['/api/auth', '/api/cron'] — string arrays used in path tests
  const arrays = new Map();
  for (const m of code.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=]+)?=\s*\[([^\]]*)\]/g)) {
    const values = [...m[2].matchAll(/['"`]([^'"`]+)['"`]/g)].map(x => x[1]);
    if (values.length) arrays.set(m[1], values);
  }
  // const isProtected = protectedRoutes.some(...) — conditions often test a variable defined from the path
  const pathVars = new Map();
  for (const m of code.matchAll(/\b(?:const|let|var)\s+(\w+)\s*=\s*([^;\n]*(?:pathname|nextUrl|\.url\b)[^;\n]*)/g)) pathVars.set(m[1], m[2]);

  const gates = [];
  const exempts = [];
  let unclassified = false;
  for (const m of skeleton.matchAll(/\bif\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    let condCode = code.slice(o + 1, c);
    const condSkel = skeleton.slice(o + 1, c);
    for (const [name, expr] of pathVars) {
      condCode = condCode.replace(new RegExp(`(!\\s*)?\\b${name}\\b(?!\\s*[.(])`, 'g'), (all, neg) => `${neg ? '!' : ''}(${expr})`);
    }
    const tests = [];
    for (const t of condCode.matchAll(/(!\s*)?[\w$.?]*pathname\s*\.\s*startsWith\s*\(\s*['"`]([^'"`]+)['"`]/g)) tests.push({ negated: Boolean(t[1]), kind: 'prefix', value: t[2] });
    for (const t of condCode.matchAll(/[\w$.?]*pathname\s*(===?|!==?)\s*['"`]([^'"`]+)['"`]/g)) tests.push({ negated: t[1].startsWith('!'), kind: 'exact', value: t[2] });
    for (const [name, values] of arrays) {
      // PUBLIC.some((p) => pathname.startsWith(p))  /  PUBLIC.includes(pathname)
      const some = condCode.match(new RegExp(`(!\\s*\\(?\\s*)?\\b${name}\\s*\\.\\s*some\\s*\\([^)]*=>[^)]*pathname[^)]*startsWith`));
      if (some) for (const v of values) tests.push({ negated: Boolean(some[1]), kind: 'prefix', value: v });
      const incl = condCode.match(new RegExp(`(!\\s*)?\\b${name}\\s*\\.\\s*includes\\s*\\([^)]*pathname`));
      if (incl) for (const v of values) tests.push({ negated: Boolean(incl[1]), kind: 'exact', value: v });
    }
    for (const [name, patterns] of routeMatchers) {
      const call = condSkel.match(new RegExp(`(!\\s*)?\\b${name}\\s*\\(`));
      if (call) for (const v of patterns) tests.push({ negated: Boolean(call[1]), kind: 'matcher', value: v });
    }
    if (tests.length === 0) {
      // The condition looks at the path in a form that is not read (regex .test, includes, a helper): don't guess
      if (/pathname|nextUrl|\.url\b/.test(condCode)) unclassified = true;
      continue;
    }
    let k = c + 1;
    while (/\s/.test(skeleton[k] || '')) k++;
    const consequent = skeleton[k] === '{' ? skeleton.slice(k, balancedRange(skeleton, k)[1] + 1) : skeleton.slice(k, k + 300).split(/;|\n/)[0];
    const enforces = NEXT_ENFORCE.test(consequent) || NEXT_IDENTITY.test(consequent) || AUTH_CALL.test(consequent);
    const exempt = NEXT_EXEMPT_BRANCH.test(consequent);
    for (const t of tests) {
      // if (X) enforce  -> X is gated;   if (!X) enforce -> X is exempt;   if (X) return next() -> X is exempt
      if (enforces) (t.negated ? exempts : gates).push(t);
      else if (exempt) (t.negated ? gates : exempts).push(t);
      else unclassified = true;
    }
  }
  return { gates, exempts, unclassified };
}

/**
 * The helper a Next.js middleware hands every request to (Supabase's updateSession(request),
 * a shared withAuth(request)): the imported file, resolved through relative paths and the "@/" alias.
 */
function nextMiddlewareDelegate(relPath, code, skeleton, files) {
  const call = skeleton.match(/\breturn\s+(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(\s*(?:req|request)\b/);
  if (!call) return null;
  const imp = [...code.matchAll(/\bimport\s*\{([^}]*)\}\s*from\s*['"]([^'"]+)['"]/g)]
    .find(m => m[1].split(',').some(p => (p.trim().split(/\s+as\s+/)[1] || p.trim().split(/\s+as\s+/)[0]).trim() === call[1]));
  if (!imp) return null;
  const spec = imp[2];
  const base = dirOf(relPath).replace(/(?:^|\/)src$/, '');
  const roots = spec.startsWith('@/') ? [base, base ? base + '/src' : 'src'].map(r => (r ? r + '/' : '') + spec.slice(2))
    : spec.startsWith('.') ? [path.posix.normalize(path.posix.join(dirOf(relPath) || '.', spec))] : [];
  const byRel = new Map(files.map(f => [rel(f), f]));
  for (const r of roots) {
    for (const ext of ['.ts', '.js', '.mjs', '/index.ts', '/index.js']) {
      const hit = byRel.get(r.replace(/^\.\//, '') + ext);
      if (hit) return hit;
    }
  }
  return null;
}

/**
 * Entries of `export const config = { matcher: ... }`: [{ source, conditional }].
 * conditional: the entry has `has` / `missing` conditions, so whether the
 * middleware runs depends on the request (a client can opt out by sending a header).
 * Returns null when there is no matcher (middleware runs on every route) and
 * an empty array when a matcher exists but could not be read.
 */
function parseNextMatcherEntries(content, skel) {
  const key = /\bmatcher\s*:\s*/g.exec(skel);
  if (!key) return null;
  const at = key.index + key[0].length;
  const unescape = (v) => v.replace(/\\\\/g, '\\');
  if (/['"`]/.test(skel[at])) {
    const end = skel.indexOf(skel[at], at + 1);
    return [{ source: unescape(content.slice(at + 1, end)), conditional: false }];
  }
  if (skel[at] !== '[') return []; // a variable or expression
  const [o, c] = balancedRange(skel, at);
  const out = [];
  let depth = 0;
  let start = o + 1;
  const take = (s, e) => {
    const elSkel = skel.slice(s, e).trim();
    const elCode = content.slice(s, e).trim();
    if (!elSkel) return;
    if (/^['"`]/.test(elSkel)) out.push({ source: unescape(elCode.slice(1, -1)), conditional: false });
    else if (elSkel.startsWith('{')) {
      const src = elCode.match(/\bsource\s*:\s*(['"`])((?:\\.|(?!\1)[^\\])*)\1/);
      if (src) out.push({ source: unescape(src[2]), conditional: /\b(?:has|missing)\s*:/.test(elSkel) });
      else out.push({ source: null, conditional: true });
    } else out.push({ source: null, conditional: true });
  };
  for (let i = o + 1; i < c; i++) {
    const ch = skel[i];
    if (ch === '[' || ch === '{' || ch === '(') depth++;
    else if (ch === ']' || ch === '}' || ch === ')') depth--;
    else if (ch === ',' && depth === 0) { take(start, i); start = i + 1; }
  }
  take(start, c);
  return out;
}

/** Path patterns of the middleware matcher (null: no matcher, []: unreadable). */
export function parseNextMatchers(content, skeleton) {
  const entries = parseNextMatcherEntries(content, skeleton ?? maskSource(content, '.ts').skeleton);
  return entries === null ? null : entries.filter(e => e.source !== null).map(e => e.source);
}

/** Converts a Next.js (path-to-regexp) matcher into a RegExp, or null when it cannot. */
export function nextMatcherRegex(matcher) {
  // Several unbounded wildcards in a row backtrack polynomially (or worse) on long paths: refuse them
  const unbounded = (String(matcher).match(/:\w+[*+]|\*|\.\+|\+\)/g) || []).length;
  if (unbounded > 3) return null;
  let out = '';
  let i = 0;
  const m = String(matcher);
  while (i < m.length) {
    const ch = m[i];
    if (ch === '(') {
      let depth = 0;
      let j = i;
      // The group is regex text from the repository: refuse forms that can backtrack catastrophically
      for (; j < m.length; j++) {
        if (m[j] === '\\') { j++; continue; }
        if (m[j] === '[') { while (j < m.length && m[j] !== ']') { if (m[j] === '\\') j++; j++; } continue; }
        if (m[j] === '(') depth++;
        else if (m[j] === ')' && --depth === 0) break;
      }
      const group = m.slice(i, j + 1);
      const quantified = /^[*+{]/.test(m[j + 1] || '');
      if (quantified && /[*+{]|\|/.test(group.slice(1, -1))) return null; // (a+)+ , (a|ab)*
      if (/\\\d|\([^()]*[*+][^()]*\)[*+{]/.test(group)) return null; // back-references, nested quantified groups
      out += group;
      i = j + 1;
      if ('*+?'.includes(m[i] || '#')) out += m[i++];
      continue;
    }
    if (ch === ':') {
      const name = (m.slice(i + 1).match(/^\w+/) || [''])[0];
      i += 1 + name.length;
      if (m[i] === '(') continue; // custom regex for the parameter follows
      const mod = '*+?'.includes(m[i] || '#') ? m[i++] : '';
      const slash = out.endsWith('\\/');
      if (slash) out = out.slice(0, -2);
      const seg = '[^/]+';
      if (mod === '*') out += `(?:\\/${seg})*`;
      else if (mod === '+') out += `(?:\\/${seg})+`;
      else if (mod === '?') out += `(?:\\/${seg})?`;
      else out += `\\/${seg}`;
      continue;
    }
    if (ch === '*') { out += '.*'; i++; continue; }
    out += ch.replace(/[.+?^${}|[\]\\/]/g, '\\$&');
    i++;
  }
  try {
    return new RegExp('^' + out + '\\/?$');
  } catch {
    return null;
  }
}

/** true / false when a matcher pattern does / does not apply to a URL path, null when unknown. */
export function nextMatcherCovers(matcher, routeUrl) {
  const rx = nextMatcherRegex(matcher);
  if (!rx) return null;
  return rx.test(routeUrl);
}

/* ───────────────────────────── ASP.NET ───────────────────────────── */

const EMPTY_ASPNET = Object.freeze({ fallback: null, controllers: null, authorizedExtensions: new Set(), extensionSites: new Map() });

/* ───────────────────────────── Spring ───────────────────────────── */

/** Glob match of one path segment: * and {var} match any run of characters, ? one. Linear-ish, no regex. */
function segmentMatches(pattern, segment) {
  const p = pattern.replace(/\{[^}]*\}/g, '*');
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < segment.length) {
    if (i < p.length && (p[i] === '?' || p[i] === segment[j])) { i++; j++; }
    else if (i < p.length && p[i] === '*') { star = i++; mark = j; }
    else if (star !== -1) { i = star + 1; j = ++mark; }
    else return false;
  }
  while (p[i] === '*') i++;
  return i === p.length;
}

/**
 * True when a Spring Ant / PathPattern (/**, *, ?, {var}, {*rest}) matches a route path.
 * Segment-based with memoisation, so a pattern full of /** cannot blow up.
 */
export function antMatches(pattern, route) {
  const ps = String(pattern).replace(/\{\*[^}]*\}/g, '**').split('/').filter(Boolean);
  const ss = String(route).split('/').filter(Boolean);
  const memo = new Map();
  const go = (i, j) => {
    const key = i * (ss.length + 1) + j;
    if (memo.has(key)) return memo.get(key);
    let r;
    if (i === ps.length) r = j === ss.length;
    else if (ps[i] === '**') r = go(i + 1, j) || (j < ss.length && go(i, j + 1));
    else r = j < ss.length && segmentMatches(ps[i], ss[j]) && go(i + 1, j + 1);
    memo.set(key, r);
    return r;
  };
  return go(0, 0);
}

/** Kept for callers written against earlier versions: a RegExp equivalent of antMatches for simple patterns. */
export function antPatternRegex(pattern) {
  return { test: (route) => antMatches(pattern, route) };
}

/** String constants declared in a Java / Kotlin file: NAME -> [values]. */
function stringConstants(code, globalConstants) {
  const consts = new Map();
  const re = /\b(\w+)\s*=\s*(?:new\s+String\s*\[\s*\]\s*)?(?:\{|(?:List|Set)\.of\s*\(|Arrays\.asList\s*\(|arrayOf\s*\(|listOf\s*\()([^;}]*)/g;
  for (const m of code.matchAll(re)) {
    const values = [...m[2].matchAll(/"([^"]*)"/g)].map(x => x[1]);
    if (values.length) consts.set(m[1], values);
  }
  for (const m of code.matchAll(/\b(\w+)\s*=\s*"([^"]*)"\s*;/g)) consts.set(m[1], [m[2]]);
  if (globalConstants) {
    for (const [k, v] of globalConstants) if (!consts.has(k)) consts.set(k, [v]);
  }
  return consts;
}

/** Patterns named by matcher call arguments: string literals and resolvable constants. */
function matcherArgs(argsCode, consts) {
  const patterns = [];
  let unresolved = false;
  for (const s of argsCode.matchAll(/"([^"]*)"/g)) patterns.push(s[1]);
  const bare = argsCode.replace(/"[^"]*"/g, ' ');
  for (const id of bare.matchAll(/(?<![\w])([A-Za-z_][\w.]*)(?![\w(])/g)) {
    const name = id[1];
    if (/^(?:HttpMethod\.\w+|GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD|new|String)$/.test(name)) continue;
    const short = name.split('.').pop();
    if (consts.has(name)) patterns.push(...consts.get(name));
    else if (consts.has(short)) patterns.push(...consts.get(short));
    else unresolved = true;
  }
  if (/\.\w+\s*\(/.test(bare.replace(/HttpMethod\.\w+/g, ''))) unresolved = true; // PathRequest.toStaticResources()...
  // requestMatchers(HttpMethod.POST, "/api/**") applies to that method only
  const methods = [...argsCode.matchAll(/\bHttpMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\b/g)].map(m => m[1]);
  return { patterns, unresolved, methods: methods.length ? methods : null };
}

const SPRING_AUTH_ACTION = /^(?:authenticated|fullyAuthenticated|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|access|denyAll|rememberMe)$/;
const SPRING_PERMIT_ACTION = /^(?:permitAll|anonymous)$/;

/**
 * Reads one SecurityFilterChain body into ordered rules, as Spring evaluates them:
 *   { scope, scopeUnknown, rules: [{ patterns, unresolved, action }], anyAction }
 * action / anyAction: 'auth' | 'permit' | null (anyAction null: no anyRequest() rule)
 */
function parseSpringChain(code, skeleton, consts) {
  const chain = { scope: null, scopeUnknown: false, rules: [], anyAction: null, hasRules: false };
  // http.securityMatcher("/api/**") / http.antMatcher(...) — a method call; a static-imported antMatcher("...")
  // inside requestMatchers(...) builds a request matcher and is not a chain scope
  for (const m of skeleton.matchAll(/\.\s*(?:securityMatcher|antMatcher|regexMatcher)\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const { patterns, unresolved } = matcherArgs(code.slice(o + 1, c), consts);
    chain.scope = (chain.scope || []).concat(patterns);
    if (unresolved || patterns.length === 0 || /regexMatcher/.test(m[0])) chain.scopeUnknown = true;
  }
  // securityMatchers(m -> m.requestMatchers("/api/**", "/oauth/**")) — the plural, lambda form
  for (const m of skeleton.matchAll(/\bsecurityMatchers\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const inner = skeleton.slice(o + 1, c);
    let found = false;
    for (const r of inner.matchAll(/\b(?:requestMatchers|antMatchers|mvcMatchers)\s*\(/g)) {
      const ro = o + 1 + r.index + r[0].length - 1;
      const [, rc] = balancedRange(skeleton, ro);
      const { patterns, unresolved } = matcherArgs(code.slice(ro + 1, rc), consts);
      chain.scope = (chain.scope || []).concat(patterns);
      if (unresolved || patterns.length === 0) chain.scopeUnknown = true;
      found = true;
    }
    if (!found) { chain.scope = chain.scope || []; chain.scopeUnknown = true; }
  }
  const events = [];
  for (const m of skeleton.matchAll(/\b(requestMatchers|antMatchers|mvcMatchers|regexMatchers|anyRequest)\s*\(/g)) {
    const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
    const next = skeleton.slice(c + 1, c + 60).match(/^\s*\.\s*(\w+)\s*\(/);
    if (!next) continue;
    const action = SPRING_AUTH_ACTION.test(next[1]) ? 'auth' : SPRING_PERMIT_ACTION.test(next[1]) ? 'permit' : null;
    if (!action) continue;
    if (m[1] === 'anyRequest') { events.push({ at: m.index, any: true, action }); continue; }
    const { patterns, unresolved, methods } = matcherArgs(code.slice(o + 1, c), consts);
    // requestMatchers(HttpMethod.GET) with no path applies to every path for that method
    const all = patterns.length === 0 && methods && !unresolved;
    events.push({ at: m.index, patterns: all ? ['/**'] : patterns, methods, unresolved: unresolved || m[1] === 'regexMatchers' || (patterns.length === 0 && !all), action });
  }
  // Kotlin DSL: authorize("/public/**", permitAll) / authorize(anyRequest, authenticated)
  for (const m of code.matchAll(/\bauthorize\s*\(\s*(?:"([^"]+)"|(anyRequest))\s*,\s*(\w+)/g)) {
    const action = SPRING_AUTH_ACTION.test(m[3]) ? 'auth' : SPRING_PERMIT_ACTION.test(m[3]) ? 'permit' : null;
    if (!action) continue;
    events.push(m[2] ? { at: m.index, any: true, action } : { at: m.index, patterns: [m[1]], unresolved: false, action });
  }
  events.sort((x, y) => x.at - y.at);
  for (const ev of events) {
    chain.hasRules = true;
    if (ev.any) { if (chain.anyAction === null) chain.anyAction = ev.action; continue; }
    if (chain.anyAction === null) chain.rules.push({ patterns: ev.patterns, methods: ev.methods || null, unresolved: ev.unresolved, action: ev.action });
  }
  return chain;
}

/* ───────────────────────────── FastAPI ───────────────────────────── */

const PY_AUTH_TOKENS = new Set(['auth', 'authn', 'authz', 'authenticated', 'authenticate', 'authorize', 'authorized', 'authorization',
  'jwt', 'oauth2', 'oauth', 'bearer', 'login', 'apikey', 'superuser', 'permission', 'permissions']);
const PY_VERBS = new Set(['require', 'requires', 'verify', 'check', 'ensure', 'validate', 'must', 'authenticate', 'authorize']);
const PY_SUBJECTS = new Set(['user', 'admin', 'token', 'role', 'roles', 'scope', 'scopes', 'key', 'session', 'staff', 'member',
  'owner', 'access', 'superuser', 'permission', 'permissions', 'login', 'auth', 'api']);

const PY_OPTIONAL_TOKENS = new Set(['optional', 'maybe', 'none', 'anonymous', 'anon', 'public', 'opt', 'nullable', 'soft']);
const PY_IDENTITY_SUBJECTS = new Set(['user', 'superuser', 'admin', 'account', 'principal', 'identity', 'member', 'staff', 'token', 'session', 'caller', 'claims']);

/** True when a FastAPI dependency name reads as an authentication dependency. */
export function pyDependencyIsAuth(name) {
  const last = String(name || '').split('.').pop();
  const tokens = last.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/_+/).filter(Boolean);
  if (tokens.length === 0) return false;
  if (tokens.some(t => PY_OPTIONAL_TOKENS.has(t))) return false;
  const joined = tokens.join('_');
  if (joined === 'security') return true; // security = HTTPBearer()
  // get_current_user / get_current_active_superuser — but not get_current_settings
  if (/^get_current_/.test(joined)) return tokens.slice(2).some(t => PY_IDENTITY_SUBJECTS.has(t)) && !['settings', 'config', 'tenant', 'locale', 'time', 'request'].includes(tokens[tokens.length - 1]);
  if (/(?:^|_)current_(?:active_)?(?:user|superuser|admin)$/.test(joined)) return true;
  if (tokens.some(t => PY_AUTH_TOKENS.has(t)) || joined.includes('api_key')) return true;
  // require_admin, verify_api_key, check_user_permissions — the name must end in what is checked
  if (PY_VERBS.has(tokens[0]) && PY_SUBJECTS.has(tokens[tokens.length - 1])) return true;
  if (tokens.includes('token') && tokens.some(t => ['header', 'verify', 'check', 'validate', 'required'].includes(t))) return true;
  return false;
}

/**
 * True when a decorator / signature / dependencies list declares an auth dependency.
 * optionalSchemes: names bound to HTTPBearer(auto_error=False) and similar, which let anonymous callers through.
 */
export function pyHasAuth(text, optionalSchemes = null, presenceOnly = null) {
  for (const m of text.matchAll(/\b(Depends|Security)\(\s*([\w.]*)/g)) {
    if (optionalSchemes && optionalSchemes.has(m[2])) continue;
    // Depends(oauth2_scheme) only requires an Authorization header to be present; the token is not validated
    if (presenceOnly && presenceOnly.has(m[2])) continue;
    if (m[1] === 'Security' && !/optional|or_none|anonymous/i.test(m[2])) return true;
    if (pyDependencyIsAuth(m[2])) return true;
  }
  const typed = text.match(/:\s*(?:Annotated\[[^\]]*)?(CurrentUser\w*|\w*(?:Auth|Token|Principal|SuperUser|AdminUser)\w*Dep\w*)\b/);
  if (typed && !/optional|OrNone|Anonymous/i.test(typed[1])) return true;
  // Depends(HTTPBearer()) inline: a header-presence check only, like Depends(oauth2_scheme)
  return false;
}

/** Names bound to a FastAPI security scheme in a file (they only check that a credential is present). */
export function pySchemeNames(code) {
  const names = new Set();
  for (const m of code.matchAll(/^\s*(\w+)\s*=\s*(?:HTTPBearer|OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|HTTPBasic|HTTPDigest|APIKey(?:Header|Cookie|Query))\s*\(/gm)) names.add(m[1]);
  return names;
}

/** Names bound to a security scheme created with auto_error=False in a Python file. */
export function pyOptionalSchemes(code) {
  const names = new Set();
  for (const m of code.matchAll(/^\s*(\w+)\s*=\s*(?:HTTPBearer|OAuth2PasswordBearer|OAuth2AuthorizationCodeBearer|HTTPBasic|HTTPDigest|APIKey(?:Header|Cookie|Query))\s*\([^)]*\bauto_error\s*=\s*False/gm)) names.add(m[1]);
  return names;
}

/** Relative path of the project file a dotted Python module name refers to, or null. */
function findPyModule(pyRels, dotted) {
  const p = String(dotted || '').replace(/^\.+/, '').replace(/\./g, '/');
  if (!p) return null;
  // An exact path from the project root wins over a file that merely ends the same way
  return pyRels.find(r => r === p + '.py' || r === p + '/__init__.py') ||
    pyRels.find(r => r.endsWith('/' + p + '.py') || r.endsWith('/' + p + '/__init__.py')) || null;
}

/**
 * Project file for a module named in `fromRel`'s imports. Leading dots are relative to
 * fromRel's package (`from . import users` in app/main.py is app/users.py), never a search.
 */
function resolvePyModule(pyRels, dotted, fromRel) {
  const name = String(dotted || '');
  const dots = name.match(/^\.*/)[0].length;
  if (dots === 0) return findPyModule(pyRels, name);
  let dir = path.posix.dirname(fromRel);
  for (let i = 1; i < dots; i++) dir = path.posix.dirname(dir);
  const base = (dir === '.' ? '' : dir + '/') + name.slice(dots).replace(/\./g, '/');
  return [base + '.py', base.replace(/\/$/, '') + '/__init__.py', (base ? base + '/' : '') + '__init__.py']
    .find(c => pyRels.includes(c.replace(/^\//, ''))) || null;
}

/**
 * Index of the colon that ends a `def` / `class` header starting at `from`, or -1.
 * Brackets are balanced so a default (x={}), a lambda or a `-> dict[str, int]` return
 * annotation does not end the header early; strings and comments are skipped.
 */
function pyHeaderColon(text, from) {
  let depth = 0;
  const max = Math.min(text.length, from + 5000);
  for (let i = from; i < max; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ':' && depth <= 0) return i;
    else if (ch === '#') { const nl = text.indexOf('\n', i); if (nl === -1) return -1; i = nl; }
    else if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < max && text[j] !== ch && text[j] !== '\n') j += text[j] === '\\' ? 2 : 1;
      i = j;
    }
  }
  return -1;
}

/**
 * Body of a Python function whose `def` starts at defIndex: the lines indented deeper than the def.
 * The header may end in a comment (blanked to spaces in the code view) or a CRLF line break.
 */
export function pyFunctionBody(text, defIndex) {
  const lineStart = text.lastIndexOf('\n', defIndex) + 1;
  const indent = (text.slice(lineStart, defIndex).match(/^[ \t]*/) || [''])[0].length;
  const colon = pyHeaderColon(text, defIndex);
  if (colon === -1) return '';
  const lineEnd = text.indexOf('\n', colon);
  if (lineEnd === -1) return text.slice(colon);
  // def f(): return x — the body is the rest of the header line
  if (text.slice(colon + 1, lineEnd).replace(/#.*/, '').trim()) return text.slice(colon, lineEnd);
  let end = lineEnd + 1;
  for (;;) {
    const next = text.indexOf('\n', end);
    const line = text.slice(end, next === -1 ? text.length : next);
    if (line.trim() && (line.match(/^[ \t]*/) || [''])[0].length <= indent) break;
    if (next === -1) { end = text.length; break; }
    end = next + 1;
  }
  return text.slice(colon, end);
}

// Who is calling, in a Flask before_request hook (code view: session keys are strings)
const PY_HOOK_SUBJECT = /\bcurrent_user\b|\bg\.user\b|\bget_jwt_identity\s*\(|\bsession\.get\s*\(\s*['"](?:user|user_id|uid|account_id|username)['"]|\bsession\s*\[\s*['"](?:user|user_id|uid|account_id|username)['"]\s*\]|['"](?:user|user_id|uid|account_id)['"]\s+not\s+in\s+session/;
// Turning the request away: 401/403, a redirect (to a login page), or an auth exception
const PY_HOOK_REJECTS = /\babort\s*\(\s*40[13]\b|\bredirect\s*\(|\braise\s+\w*(?:Unauthorized|Forbidden|NotAuthenticated|PermissionDenied)\w*|\breturn\b[^\n]*\b40[13]\b|\blogin_manager\.unauthorized\s*\(/;

/**
 * A Flask @bp.before_request hook that rejects anonymous callers:
 *   { guarded: true, exempts: ['/api/'] } or null.
 * The hook must test the caller negatively (not current_user.is_authenticated, g.user is None)
 * and reject with 401/403 or a redirect, or call verify_jwt_in_request(). A CSRF check or a
 * 429 rate limit is not authentication. Paths it lets through first (request.path.startswith(...)
 * followed by a bare return) are exemptions.
 */
export function pyHookGuard(body, extraAuth = null) {
  if (!body) return null;
  const lines = body.split('\n');
  let guarded = /\bverify_jwt_in_request\s*\(\s*\)/.test(body) || Boolean(extraAuth && extraAuth.test(body));
  const exempts = [];
  for (let i = 0; i < lines.length; i++) {
    const cond = lines[i].match(/^\s*if\s+(.*):\s*(.*)$/);
    if (!cond) continue;
    const indent = lines[i].match(/^\s*/)[0].length;
    let branch = cond[2];
    for (let j = i + 1; j < lines.length && (!lines[j].trim() || lines[j].match(/^\s*/)[0].length > indent); j++) branch += '\n' + lines[j];
    const negative = /\bnot\b|\bis\s+None\b|==\s*None\b/.test(cond[1]);
    if (PY_HOOK_SUBJECT.test(cond[1]) && negative && PY_HOOK_REJECTS.test(branch)) guarded = true;
    if (/request\.(?:path|full_path|url_rule)/.test(cond[1]) && /^\s*return\s*(?:None)?\s*$/m.test(branch.trim() || 'x')) {
      for (const p of cond[1].matchAll(/startswith\s*\(\s*\(?([^)]*)\)?\s*\)/g)) {
        for (const v of p[1].matchAll(/['"]([^'"]+)['"]/g)) exempts.push(v[1]);
      }
    }
  }
  return guarded ? { guarded: true, exempts } : null;
}

/** Hooks declared with @name.before_request / before_app_request in a file: name -> guard. */
export function pyHookGuards(code, extraAuth = null) {
  const out = new Map();
  for (const h of code.matchAll(/@(\w+)\.before_(?:app_)?request\b[^\n]*\n(?:\s*@[^\n]*\n)*\s*def\s+\w+\s*\(/g)) {
    const decorators = h[0];
    const body = pyFunctionBody(code, h.index + h[0].search(/def\s/));
    const g = /@[\w.]*(?:login_required|jwt_required\(\s*\)|auth_required)/.test(decorators) ? { guarded: true, exempts: [] } : pyHookGuard(body, extraAuth);
    if (g && !out.has(h[1])) out.set(h[1], { ...g, index: h.index });
  }
  return out;
}

/** Routers / blueprints declared per Python file: rel -> Map(name -> { prefix, flask }). */
function collectPyRouterDecls(files) {
  const decls = new Map();
  for (const file of files) {
    if (file.ext !== '.py') continue;
    const skeleton = getSkeleton(file);
    if (!skeleton || !/\b(?:APIRouter|Blueprint)\s*\(/.test(skeleton)) continue;
    const code = getCode(file);
    const map = new Map();
    for (const m of skeleton.matchAll(/\b(\w+)\s*=\s*(APIRouter|Blueprint)\s*\(/g)) {
      const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
      const prefix = (code.slice(o, c).match(/\b(?:url_)?prefix\s*=\s*['"]([^'"]*)['"]/) || [])[1] || '';
      map.set(m[1], { prefix: prefix.replace(/\/$/, ''), flask: m[2] === 'Blueprint' });
    }
    // A guarding before_request hook declared next to the blueprint travels with it
    for (const [name, g] of pyHookGuards(code)) if (map.has(name)) Object.assign(map.get(name), { guarded: true, exempts: g.exempts, hookFile: rel(file) });
    if (map.size) decls.set(rel(file), map);
  }
  return decls;
}

/**
 * A router / blueprint that a Python file imports by name (`from app.main import bp`):
 * { prefix, flask, module } or null.
 */
export function importedPyRouter(project, code, name, relPath = '') {
  if (!project?.pyRouterDecls?.size) return null;
  const esc = name.replace(/[^\w]/g, '');
  for (const m of code.matchAll(/^\s*from\s+([\w.]+)\s+import\s+\(?([^)\n]+)\)?/gm)) {
    const names = m[2].split(',').map(x => x.trim().split(/\s+as\s+/));
    const hit = names.find(([orig, alias]) => (alias || orig) === esc);
    if (!hit) continue;
    // from . import bp  /  from .admin import bp  — relative to this file's package
    const module = resolvePyModule(project.pyRels, m[1], relPath);
    const decl = module ? project.pyRouterDecls.get(module)?.get(hit[0]) : null;
    if (decl) return { ...decl, module, name: hit[0] };
  }
  return null;
}

/** include_router(module.router, prefix=..., dependencies=[...]) across the project. */
function collectPyIncludes(files, extraAuth) {
  const pyFiles = files.filter(f => f.ext === '.py');
  const pyRels = pyFiles.map(rel);
  const sites = new Map(); // target -> [{ guarded, prefix, evidence }]
  // UPPER_CASE string constants (API_V1_STR: str = "/api/v1"), for prefix=settings.API_V1_STR
  const constants = new Map();
  for (const file of pyFiles) {
    for (const m of (getCode(file) || '').matchAll(/^\s*([A-Z][A-Z0-9_]{2,})\s*(?::\s*[\w\[\], |.]+)?\s*=\s*['"](\/[^'"]*)['"]\s*$/gm)) {
      constants.set(m[1], constants.has(m[1]) && constants.get(m[1]) !== m[2] ? null : m[2]);
    }
  }
  for (const file of pyFiles) {
    const code = getCode(file);
    if (!code || !/include_router|register_blueprint/.test(code)) continue;
    const skeleton = getSkeleton(file);
    const modules = new Map(); // local name -> module path (dotted)
    const importedNames = new Map(); // local alias -> router variable name in its module
    for (const m of code.matchAll(/^\s*from\s+([\w.]+)\s+import\s+\(?([^)\n]+)\)?/gm)) {
      for (const part of m[2].split(',')) {
        const [orig, alias] = part.trim().split(/\s+as\s+/);
        if (!orig) continue;
        // from x.admin import router as admin_router -> the module is x.admin, the variable is router
        const isVar = /(?:router|bp|blueprint)$/i.test(orig.trim());
        // from . import users -> ".users" (not "..users", which would mean the parent package)
        modules.set((alias || orig).trim(), isVar ? m[1] : m[1].endsWith('.') ? m[1] + orig.trim() : `${m[1]}.${orig.trim()}`);
        if (isVar) importedNames.set((alias || orig).trim(), orig.trim());
      }
    }
    for (const m of code.matchAll(/^\s*import\s+([\w.]+)(?:\s+as\s+(\w+))?/gm)) modules.set(m[2] || m[1], m[1]);

    for (const m of skeleton.matchAll(/(?:\b(\w+)\s*)?\.(?:include_router|register_blueprint)\s*\(/g)) {
      const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
      const argsSkel = skeleton.slice(o + 1, c);
      const argsCode = code.slice(o + 1, c);
      const first = (argsSkel.match(/^\s*([\w.]+)/) || [])[1];
      if (!first) continue;
      // admin.router -> module admin, variable router; admin_router (from x.admin import router as admin_router) -> variable router
      let local = first;
      let routerVar = 'router';
      const dot = first.lastIndexOf('.');
      if (dot !== -1 && modules.has(first.slice(0, dot))) { local = first.slice(0, dot); routerVar = first.slice(dot + 1); }
      else if (importedNames.has(first)) routerVar = importedNames.get(first);
      const dotted = modules.get(local);
      let target = dotted ? resolvePyModule(pyRels, dotted, rel(file)) : null;
      if (!target && dotted) {
        // from .auth import auth as auth_blueprint -> no auth/auth.py, so auth is a variable of the auth module
        const cut = dotted.lastIndexOf('.');
        target = resolvePyModule(pyRels, dotted.slice(0, cut) || '.', rel(file));
        routerVar = dotted.slice(cut + 1);
      } else if (!dotted && new RegExp(`\\b${first.replace(/\W/g, '\\$&')}\\s*=\\s*(?:APIRouter|Blueprint)\\s*\\(`).test(skeleton)) {
        // declared and registered in the same file
        target = rel(file);
        routerVar = first;
      }
      if (!target) continue;
      const deps = (() => {
        const d = /\bdependencies\s*=\s*\[/.exec(argsSkel);
        if (!d) return '';
        const [dO, dC] = balancedRange(argsSkel, d.index + d[0].length - 1);
        return argsSkel.slice(dO, dC + 1);
      })();
      let prefix = (argsCode.match(/\b(?:url_)?prefix\s*=\s*['"]([^'"]*)['"]/) || [])[1] ?? null;
      if (prefix === null) {
        const named = (argsCode.match(/\b(?:url_)?prefix\s*=\s*([\w.]+)/) || [])[1];
        const value = named ? constants.get(named.split('.').pop()) : null;
        if (value) prefix = value;
      }
      const key = `${target}#${routerVar}`;
      if (!sites.has(key)) sites.set(key, []);
      sites.get(key).push({
        guarded: pyHasAuth(deps, pyOptionalSchemes(code), pySchemeNames(code)) || Boolean(extraAuth && extraAuth.test(deps)),
        prefix,
        parent: m[1] ? `${rel(file)}#${m[1]}` : null,
        evidence: `include_router dependencies (${rel(file)})`
      });
    }
  }
  // A router included into another router inherits that router's own prefix and dependencies
  const out = new Map();
  const resolveInclude = (key, seen = new Set()) => {
    if (out.has(key)) return out.get(key);
    const list = sites.get(key);
    if (!list || seen.has(key)) return null;
    seen.add(key);
    const sameParent = list[0].parent && list.every(x => x.parent === list[0].parent) && list[0].parent !== key;
    const parent = sameParent ? resolveInclude(list[0].parent, seen) : null;
    const same = list.every(x => x.prefix === list[0].prefix);
    const own = same ? list[0].prefix : null;
    const prefix = same ? ((parent?.prefix || '') + (own || '')) || null : null;
    const ownGuard = list.every(x => x.guarded);
    const value = { ownPrefix: own, guarded: ownGuard || Boolean(parent?.guarded), prefix, evidence: ownGuard ? list[0].evidence : parent?.guarded ? parent.evidence : list[0].evidence };
    out.set(key, value);
    return value;
  };
  for (const key of sites.keys()) resolveInclude(key);
  return out;
}

/** `static final String NAME = "..."` across Java / Kotlin files: NAME and Class.NAME -> value. */
function collectJavaConstants(files) {
  const out = new Map();
  for (const file of files) {
    if (file.ext !== '.java' && file.ext !== '.kt') continue;
    const code = getCode(file);
    if (!code || !/\bfinal\b|\bconst\s+val\b/.test(code)) continue;
    const cls = (code.match(/\b(?:class|interface|object)\s+(\w+)/) || [])[1];
    for (const m of code.matchAll(/\b(?:static\s+final\s+String|final\s+static\s+String|const\s+val)\s+(\w+)\s*(?::\s*String\s*)?=\s*"([^"]*)"/g)) {
      out.set(m[1], m[2]);
      if (cls) out.set(`${cls}.${m[1]}`, m[2]);
    }
  }
  return out;
}

/**
 * Spring enforces @PreAuthorize / @Secured / @RolesAllowed only when method security is
 * switched on, and each family separately:
 *   @EnableMethodSecurity                      -> @PreAuthorize (securedEnabled / jsr250Enabled add the others)
 *   @EnableGlobalMethodSecurity(prePostEnabled = true, securedEnabled = true, jsr250Enabled = true)
 */
function collectMethodSecurity(files) {
  const out = { prePost: false, secured: false, jsr250: false, declared: false };
  for (const file of files) {
    if ((file.ext !== '.java' && file.ext !== '.kt') || isTestPath(rel(file))) continue;
    const code = getCode(file);
    if (!code || !/@Enable(?:Global)?MethodSecurity\b/.test(code)) continue;
    for (const m of code.matchAll(/@Enable(Global)?MethodSecurity\b(\s*\(([^)]*)\))?/g)) {
      const args = m[3] || '';
      out.declared = true;
      if (m[1]) {
        if (/prePostEnabled\s*=\s*true/.test(args)) out.prePost = true;
      } else if (!/prePostEnabled\s*=\s*false/.test(args)) out.prePost = true;
      if (/securedEnabled\s*=\s*true/.test(args)) out.secured = true;
      if (/jsr250Enabled\s*=\s*true/.test(args)) out.jsr250 = true;
    }
  }
  return out;
}

/* ───────────────────────────── build ───────────────────────────── */

function compileExtraAuth(names) {
  const clean = (Array.isArray(names) ? names : []).filter(n => typeof n === 'string' && /^[\w$.]+$/.test(n));
  if (clean.length === 0) return null;
  return new RegExp('(?:^|[^\\w$])(?:' + clean.map(n => n.replace(/[.$]/g, '\\$&')).join('|') + ')(?![\\w$])');
}

/**
 * @param options.authIdentifiers  extra middleware / dependency names the project uses for auth
 */
export function buildProjectAuthContext(files = [], options = {}) {
  const extraAuth = compileExtraAuth(options.authIdentifiers);
  const isAuthName = (text) => AUTH_IDENT.test(text) || Boolean(extraAuth && extraAuth.test(text));
  const express = collectExpressMounts(files, isAuthName);
  const ctx = {
    extraAuth,
    nextMiddlewares: [],
    aspnet: new Map(), // project dir -> { fallback, controllers, authorizedExtensions:Set }
    aspnetProjectDirs: [],
    csClasses: new Map(), // class name -> { base, authorize, allowAnonymous, file }
    springModuleDirs: [],
    springChains: new Map(), // module dir -> [{ file, scope, scopeUnknown, permitAll, permitUnknown }]
    springIgnoring: new Map(), // module dir -> { patterns, unknown }
    javaConstants: collectJavaConstants(files), // NAME and Class.NAME -> string value
    methodSecurity: collectMethodSecurity(files), // which method-security annotations Spring will enforce
    spring: null, // first chain found, kept for callers written against earlier versions
    expressMountGuards: express.guards,
    expressMountPrefixes: express.prefixes,
    expressRouterVars: express.routerVars,
    expressRateLimits: express.rateLimits,
    filesByRel: new Map(files.map(f => [rel(f), f])),
    pyIncludes: collectPyIncludes(files, extraAuth),
    pyRels: files.filter(f => f.ext === '.py').map(rel),
    pyRouterDecls: collectPyRouterDecls(files)
  };

  ctx.aspnetProjectDirs = [...new Set(files.filter(f => f.ext === '.csproj').map(f => dirOf(rel(f))))];
  const aspnetFor = (relPath) => {
    const dir = projectDirOf(relPath, ctx.aspnetProjectDirs);
    if (!ctx.aspnet.has(dir)) ctx.aspnet.set(dir, { fallback: null, controllers: null, authorizedExtensions: new Set(), extensionSites: new Map() });
    return ctx.aspnet.get(dir);
  };

  ctx.springModuleDirs = [...new Set(files.filter(f => /(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$/.test(rel(f))).map(f => dirOf(rel(f))))];

  for (const file of files) {
    const relPath = rel(file);

    if (NEXT_MIDDLEWARE_FILE.test(relPath) && JS_EXTS.has(file.ext)) {
      const skeleton = getSkeleton(file);
      const code = getCode(file);
      let info = skeleton ? analyseNextMiddleware(code, skeleton, extraAuth) : null;
      let source = relPath;
      if (!info && skeleton) {
        // export async function middleware(req) { return await updateSession(req) } — follow the imported helper
        const delegate = nextMiddlewareDelegate(relPath, code, skeleton, files);
        if (delegate) {
          const dInfo = analyseNextMiddleware(getCode(delegate), getSkeleton(delegate), extraAuth);
          if (dInfo) { info = dInfo; source = `${relPath} → ${rel(delegate)}`; }
        }
      }
      if (info) {
        const dir = dirOf(relPath).replace(/(?:^|\/)src$/, '');
        ctx.nextMiddlewares.push({
          file: source, baseDir: dir, inSrc: /(?:^|\/)src\/[^/]+$/.test(relPath),
          entries: parseNextMatcherEntries(code, skeleton), ...info
        });
      }
    }

    if (file.ext === '.cs' && !isTestPath(relPath)) {
      const skeleton = getSkeleton(file);
      if (!skeleton) continue;
      const info = aspnetFor(relPath);
      if (/\bFallbackPolicy\s*=[^;]*?RequireAuthenticatedUser|\bSetFallbackPolicy\s*\([^;]*?RequireAuthenticatedUser/.test(skeleton)) info.fallback = relPath;
      if (/MapControllers\s*\(\s*\)\s*\.RequireAuthorization\s*\(|new\s+AuthorizeFilter\s*\(/.test(skeleton)) info.controllers = relPath;
      // orders.MapOrdersApiV1().RequireAuthorization(): every endpoint that method maps is protected,
      // but only when *every* call site is chained that way
      for (const m of skeleton.matchAll(/\.(Map\w+)\s*\(\s*\)/g)) {
        const rest = skeleton.slice(m.index + m[0].length, m.index + m[0].length + 400);
        const chain = rest.match(/^(?:\s*\.\s*\w+\s*\([^()]*\))*/)[0];
        if (!info.extensionSites.has(m[1])) info.extensionSites.set(m[1], []);
        info.extensionSites.get(m[1]).push(/\.\s*RequireAuthorization\s*\(/.test(chain));
      }
      const dir = projectDirOf(relPath, ctx.aspnetProjectDirs);
      for (const m of skeleton.matchAll(/\bclass\s+(\w+)(?:\s*<[^>{;\n]{0,200}>)?(?:\s*:\s*([\w.]+))?/g)) {
        // Attribute header: back to the previous ; { or }, within a bounded window
        const from = Math.max(0, m.index - 2000);
        const win = skeleton.slice(from, m.index);
        const boundary = from + Math.max(win.lastIndexOf('}'), win.lastIndexOf(';'), win.lastIndexOf('{'));
        const header = skeleton.slice(boundary + 1, m.index);
        if (!ctx.csClasses.has(m[1])) ctx.csClasses.set(m[1], []);
        ctx.csClasses.get(m[1]).push({
          base: m[2] ? m[2].split('.').pop() : null,
          authorize: /[[,]\s*Authorize\b/.test(header),
          allowAnonymous: /[[,]\s*AllowAnonymous\b/.test(header),
          file: relPath,
          dir
        });
      }
    }

    if ((file.ext === '.java' || file.ext === '.kt') && !isTestPath(relPath)) {
      const skeleton = getSkeleton(file);
      if (!skeleton || !/SecurityFilterChain|anyRequest|WebSecurityCustomizer|ignoring\s*\(/.test(skeleton)) continue;
      const code = getCode(file);
      const consts = stringConstants(code, ctx.javaConstants);
      const module = projectDirOf(relPath, ctx.springModuleDirs.length ? ctx.springModuleDirs : [relPath.includes('/src/') ? relPath.slice(0, relPath.indexOf('/src/')) : '']);
      const chains = [];
      const bodies = [];
      for (const m of skeleton.matchAll(/\bSecurityFilterChain\s+\w+\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{|\bfun\s+\w+\s*\([^)]*\)\s*:\s*SecurityFilterChain\s*\{/g)) {
        const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
        // @Order(1) on the @Bean method; beans without it come last (Ordered.LOWEST_PRECEDENCE)
        const header = code.slice(Math.max(0, m.index - 300), m.index);
        const ord = header.match(/@Order\s*\(\s*(-?\d+|Ordered\.HIGHEST_PRECEDENCE|Ordered\.LOWEST_PRECEDENCE)[^)]*\)\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:public\s+|protected\s+|private\s+)?$/);
        const order = !ord ? Number.MAX_SAFE_INTEGER : /HIGHEST/.test(ord[1]) ? Number.MIN_SAFE_INTEGER : /LOWEST/.test(ord[1]) ? Number.MAX_SAFE_INTEGER : Number(ord[1]);
        bodies.push([o, c + 1, order]);
      }
      if (bodies.length === 0 && /anyRequest\s*\(/.test(skeleton)) bodies.push([0, skeleton.length, Number.MAX_SAFE_INTEGER]);
      bodies.forEach(([s0, e0, order], idx) => {
        const chain = parseSpringChain(code.slice(s0, e0), skeleton.slice(s0, e0), consts);
        chains.push({ file: relPath, order, seq: idx, ...chain });
      });
      if (chains.length) {
        if (!ctx.springChains.has(module)) ctx.springChains.set(module, []);
        ctx.springChains.get(module).push(...chains);
        if (!ctx.spring) ctx.spring = { file: relPath, permitAll: chains[0].rules.filter(r => r.action === 'permit').flatMap(r => r.patterns) };
      }
      for (const m of skeleton.matchAll(/\bignoring\s*\(\s*\)\s*\.\s*(?:requestMatchers|antMatchers|mvcMatchers)\s*\(/g)) {
        const [o, c] = balancedRange(skeleton, m.index + m[0].length - 1);
        const { patterns, unresolved } = matcherArgs(code.slice(o + 1, c), consts);
        if (!ctx.springIgnoring.has(module)) ctx.springIgnoring.set(module, { patterns: [], unknown: false });
        const ig = ctx.springIgnoring.get(module);
        ig.patterns.push(...patterns);
        if (unresolved) ig.unknown = true;
      }
    }
  }

  for (const info of ctx.aspnet.values()) {
    for (const [name, sites] of info.extensionSites) if (sites.length && sites.every(Boolean)) info.authorizedExtensions.add(name);
  }

  // Spring applies the first chain (by @Order) whose security matcher fits; a catch-all chain goes last among equals
  for (const list of ctx.springChains.values()) list.sort((a, b) => (a.order - b.order) || ((a.scope ? 0 : 1) - (b.scope ? 0 : 1)) || (a.seq - b.seq));
  return ctx;
}

/** Global ASP.NET Core authorization that applies to a file's project, if any. */
export function aspnetGuardsFor(project, relPath) {
  if (!project?.aspnet) return EMPTY_ASPNET;
  const dir = projectDirOf(relPath, project.aspnetProjectDirs || []);
  return project.aspnet.get(dir) || EMPTY_ASPNET;
}

/**
 * Attributes a controller inherits from its base classes:
 * { authorize, allowAnonymous, from } or null. The whole chain is walked, so an
 * [AllowAnonymous] further up still wins. A base class is looked up in the same
 * .csproj first; one declared elsewhere is used only when its name is unique.
 */
export function csInheritedAuth(project, baseName, relPath = '') {
  const classes = project?.csClasses;
  if (!classes || !baseName) return null;
  const dir = projectDirOf(relPath, project.aspnetProjectDirs || []);
  const lookup = (name) => {
    const list = classes.get(name);
    if (!list || list.length === 0) return null;
    return list.find(c => c.dir === dir) || (list.length === 1 ? list[0] : null);
  };
  const out = { authorize: false, allowAnonymous: false, from: null };
  let name = baseName;
  const seen = new Set();
  for (let depth = 0; depth < 8 && name && !seen.has(name); depth++) {
    seen.add(name);
    const c = lookup(name);
    if (!c) break;
    if (c.allowAnonymous) { out.allowAnonymous = true; out.from = out.from || name; }
    if (c.authorize && !out.authorize) { out.authorize = true; out.from = name; }
    name = c.base;
  }
  return out.authorize || out.allowAnonymous ? out : null;
}

/**
 * How Spring's SecurityFilterChain treats a route:
 *   { state: 'protected' | 'unknown', evidence } or null when no chain requires auth for it.
 * Chains are tried in @Order; the first whose security matcher fits decides, and
 * inside it the first matching rule (requestMatchers ... / anyRequest()) wins.
 * Accepts (project, route) for callers written against earlier versions.
 */
export function springGuardFor(project, route, relPath = '', method = null) {
  if (!project) return null;
  const modules = project.springModuleDirs?.length ? project.springModuleDirs : null;
  const module = modules ? projectDirOf(relPath, modules) : (relPath.includes('/src/') ? relPath.slice(0, relPath.indexOf('/src/')) : '');
  let chains = project.springChains?.get(module);
  if (!chains && !relPath && project.springChains?.size) chains = [...project.springChains.values()][0];
  if (!chains || chains.length === 0) return null;

  const ignoring = project.springIgnoring?.get(module);
  if (ignoring?.patterns.some(p => antMatches(p, route))) return null;
  const unknown = (chain, why) => ({ state: 'unknown', evidence: `SecurityFilterChain ${why} (${chain.file})` });
  for (const chain of chains) {
    if (chain.scope && !chain.scope.some(p => antMatches(p, route))) {
      if (chain.scopeUnknown) return unknown(chain, 'with a security matcher that could not be read');
      continue;
    }
    if (ignoring?.unknown) return unknown(chain, 'ignoring() uses values that could not be resolved');
    for (const rule of chain.rules) {
      if (rule.methods && method !== null) {
        if (method === 'ANY') return unknown(chain, 'has rules for specific HTTP methods and this mapping accepts any method');
        if (!rule.methods.includes(method)) continue;
      }
      if (rule.patterns.some(p => antMatches(p, route))) {
        return rule.action === 'auth' ? { state: 'protected', evidence: `SecurityFilterChain requires auth for this path (${chain.file})` } : null;
      }
      if (rule.unresolved) return unknown(chain, 'rule uses values that could not be resolved');
    }
    if (chain.anyAction === 'auth') return { state: 'protected', evidence: `SecurityFilterChain anyRequest().authenticated() (${chain.file})` };
    if (chain.anyAction === 'permit' || !chain.hasRules) return null;
    return unknown(chain, 'has no rule for this path');
  }
  return null;
}

/** URL a Next.js route answers on: route groups such as (shop) are not part of it. */
const nextUrl = (routeUrl) => routeUrl.replace(/\/\([^/]*\)(?=\/|$)/g, '') || '/';

/**
 * Next.js middleware that applies to a route:
 *   { file, state: 'protected' | 'unknown', reason } or null.
 */
export function findNextMiddlewareGuard(project, relPath, routeUrl) {
  const url = nextUrl(routeUrl);
  let unknown = null;
  const coversTest = (t) => t.kind === 'prefix' ? prefixCovers(t.value, url)
    : t.kind === 'exact' ? url === t.value
    : nextMatcherCovers(t.value, url) === true;
  for (const mw of project?.nextMiddlewares || []) {
    const inside = mw.baseDir ? (relPath.startsWith(mw.baseDir + '/') ? relPath.slice(mw.baseDir.length + 1) : null) : relPath;
    // Next loads middleware.ts from the project root, or from src/ when the app lives in src/
    if (inside === null || !(mw.inSrc ? /^src\/(?:app|pages)\// : /^(?:app|pages)\//).test(inside)) continue;

    let covered = true;
    let conditional = false;
    if (mw.entries) {
      const hits = mw.entries.map(e => ({ e, r: e.source === null ? null : nextMatcherCovers(e.source, url) }));
      const yes = hits.filter(h => h.r === true);
      covered = yes.length ? true : (hits.some(h => h.r === null) || mw.entries.length === 0) ? null : false;
      conditional = yes.length > 0 && yes.every(h => h.e.conditional);
    }
    if (covered === false) continue;
    if (covered === null) { unknown = unknown || { file: mw.file, state: 'unknown', reason: 'matcher could not be evaluated' }; continue; }
    if (conditional) { unknown = unknown || { file: mw.file, state: 'unknown', reason: 'matcher has has/missing conditions, so a request can skip the middleware' }; continue; }

    if ((mw.exempts || []).some(coversTest)) continue; // explicitly let through
    if ((mw.gates || []).length > 0 && !mw.gates.some(coversTest)) {
      unknown = unknown || { file: mw.file, state: 'unknown', reason: 'middleware checks auth only for some paths' };
      continue;
    }
    if (mw.unclassified && !(mw.gates || []).some(coversTest)) {
      unknown = unknown || { file: mw.file, state: 'unknown', reason: 'middleware has path conditions that could not be read' };
      continue;
    }
    return { file: mw.file, state: 'protected' };
  }
  return unknown;
}
