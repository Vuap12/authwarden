import path from 'path';
import { readText, getLines, getCode, getSkeleton, getCodeLines, getSkeletonLines, isTestPath, lineAt, balancedRange, bodyBraceAfter, braceBlocks, enclosingBlock } from '../utils/fileContext.js';
import { helperAuth, firstWrite } from './helperAuth.js';
import {
  findNextMiddlewareGuard, aspnetGuardsFor, springGuardFor, csInheritedAuth, prefixCovers, pyHasAuth, pyOptionalSchemes, pySchemeNames, pyHookGuard, pyFunctionBody, importedPyRouter, pyHookGuards,
  AUTH_IDENT, NON_ENFORCING, bodyEnforces, swallowingTries, guardArgEnforces, unlessPaths
} from './authContext.js';

/**
 * API & Authorization Scanner
 * Detects Shadow APIs, Missing Auth, BOLA / IDOR, Insecure Server Actions,
 * Unthrottled Auth Endpoints, and Sensitive Data Exposure, and records a
 * route inventory.
 *
 * Three aligned views of each file are used (see utils/fileContext.js):
 *   code     - comments removed: used to find routes and read their paths
 *   skeleton - comments and literal contents removed: used for every decision
 *              about whether auth is present, so a word in a string, a path or
 *              a comment can never make a route look protected
 */

export const ADMIN_ROUTE_PATTERNS = [
  /\/admin\b/i,
  /\/dashboard\b/i,
  /\/internal\b/i,
  /\/private\b/i,
  /\/_debug\b/i,
  /\/manage\b/i,
  /\/billing\b/i,
  /\/export\b/i,
  /\/users\/delete\b/i,
  /\/settings\/security\b/i
];

export const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

// Endpoints that are anonymous by design: sign-in flows, webhooks, health checks, contact forms.
const PUBLIC_ROUTE_SUBSTRING = /login|register|signup|forgot|webhook|callback|health/i;
const PUBLIC_ROUTE_SEGMENT = /(?:^|[/_.-])(?:auth|logout|signin|sign-in|sign-up|reset\w*|recover\w*|refresh\w*|verify\w*|confirm\w*|oauth\d?|sso|saml|ping|contact|subscribe|unsubscribe|csp-report)(?:[/_.-]|$)/i;
export const isPublicByDesign = (routePath) => PUBLIC_ROUTE_SUBSTRING.test(routePath) || PUBLIC_ROUTE_SEGMENT.test(routePath);

// POST /users is how most APIs register an account: worth a look, rarely a missing check
const looksLikeRegistration = (method, routePath) => method === 'POST' && /\/(?:users?|accounts?|members?|customers?)\/?$/i.test(routePath);
const REGISTRATION_NOTE = ' A POST to this path is usually account registration, which is public by design; confirm it cannot set privileged fields such as a role.';

// router.post('/users', form) in a browser bundle is an HTTP client call (Inertia), not a route
const CLIENT_SIDE_FILE = /(?:\bfrom\s*|\brequire\s*\(\s*)['"](?:@inertiajs\/[^'"]+|react|react-dom|vue|svelte)['"]/;

const RATE_LIMIT_SIGNALS = [
  /ratelimit/i,
  /limiter/i,
  /throttle/i,
  /slowdown/i,
  /quota/i,
  /bottleneck/i
];

const JS_ROUTE_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs']);
// Per scanned project: request body keys the server fills in from the caller's identity.
const serverSetBodyKeysMemo = new WeakMap();
const TS_EXTS = new Set(['.ts', '.tsx', '.mts', '.cts']);
/** End of the type expression that starts at `at` in a skeleton, or -1: `{ userId: string }[] | null`. */
function typeEnd(skel, at) {
  const CLOSE = { '{': '}', '[': ']', '(': ')', '<': '>' };
  const limit = Math.min(skel.length, at + 2000);
  const blank = (k) => { while (k < limit && /\s/.test(skel[k])) k++; return k; };
  const group = (k) => {
    const open = skel[k];
    for (let depth = 0; k < limit; k++) {
      if (skel[k] === open) depth++;
      else if (skel[k] === CLOSE[open] && !(open === '<' && skel[k - 1] === '=') && --depth === 0) return k + 1;
    }
    return -1;
  };
  let k = blank(at);
  for (;;) {
    if (skel[k] === '|' || skel[k] === '&') k = blank(k + 1); // a leading bar, as in multi-line unions
    const word = /^(?:(?:readonly|keyof|typeof)\s+)*[\w$]+(?:\s*\.\s*[\w$]+)*/.exec(skel.slice(k, k + 200));
    if (word) k += word[0].length;
    else if (/["'`]/.test(skel[k] || '')) {
      const end = skel.indexOf(skel[k], k + 1);
      if (end === -1 || end >= limit) return -1;
      k = end + 1;
    } else if (skel[k] === '{' || skel[k] === '(' || skel[k] === '[') k = group(k);
    else return -1;
    // Type arguments and array brackets belong to the operand they follow.
    while (k !== -1 && (skel[k] === '<' || skel[k] === '[')) k = group(k);
    if (k === -1) return -1;
    const next = blank(k);
    if (!/[|&]/.test(skel[next] || '') || skel[next + 1] === skel[next]) return k;
    k = next;
  }
}
const lineWithoutTypesMemo = new WeakMap();
/**
 * The code lines of a TypeScript file with the types of values blanked: `x as { userId: string }`,
 * `x satisfies T`, `const x: { userId: string } = ...`, `<{ userId: string }>x`, `parse<{ userId: string }>(x)`,
 * and the bodies of `type T = ...` and `interface T { ... }`.
 * A type describes a value and checks nothing, so an owner word in it is no evidence of an
 * ownership check. Signatures keep their types. Line numbers and columns do not move.
 */
function codeLinesWithoutTypes(file) {
  if (!TS_EXTS.has(file.ext)) return getCodeLines(file);
  if (lineWithoutTypesMemo.has(file)) return lineWithoutTypesMemo.get(file);
  const skel = getSkeleton(file);
  const spans = [];
  for (const m of skel.matchAll(/\b(?:as|satisfies)\s+(?!const\b)|\b(?:const|let|var)\s+(?:\{[^{}]*\}|\[[^[\]]*\]|[\w$]+)\s*:|<(?=\s*\{)|\btype\s+[\w$]+\s*=(?!=)|\binterface\s+[\w$]+\s*(?=\{)/g)) {
    if (/^(?:as|satisfies)/.test(m[0])) {
      let prev = m.index - 1;
      while (prev >= 0 && /\s/.test(skel[prev])) prev--;
      if (!/[\w$)\]}"'`!]/.test(skel[prev] || '')) continue; // a name (`as = 1`), not a cast
      if (/^\s*(?:import|export)\b/.test(skel.slice(skel.lastIndexOf('\n', m.index) + 1, m.index))) continue; // a renamed import
    }
    const from = m.index + m[0].length;
    const to = typeEnd(skel, from);
    if (to === -1) continue;
    if (/:$/.test(m[0]) && !/^\s*(?:=(?![=>])|;|\n)/.test(skel.slice(to, to + 80))) continue;
    if (m[0] === '<' && !/^\s*>/.test(skel.slice(to, to + 80))) continue;
    spans.push([from, to]);
  }
  let lines = getCodeLines(file);
  if (spans.length) {
    const chars = getCode(file).split('');
    for (const [from, to] of spans) for (let k = from; k < to; k++) if (chars[k] !== '\n') chars[k] = ' ';
    lines = chars.join('').split('\n');
  }
  lineWithoutTypesMemo.set(file, lines);
  return lines;
}
// Names of owner keys. A Server Action argument or a variable taken from the request with one of
// these names is chosen by the caller, so it identifies nobody.
const OWNER_WORD = 'user_?id|tenant_?id|owner_?id|org_?id|account_?id|author_?id|member_?id|customer_?id';
const ACTION_OWNER_PARAM = new RegExp(`^(?:${OWNER_WORD})$`, 'i');
// Calls that check a token's signature: jwt.verify(t), jwtVerify(t), getToken({ req }), unsealData(...).
// Decoding alone (jwt.decode, jwtDecode) checks nothing: the caller can write any claim.
const TOKEN_IDENTITY_CALL = /\b(?:verify|jwtVerify|getToken|verifyToken|verifyIdToken|unsealData|unseal)\s*\(/i;
// Request input a handler reads: req.query.x, req.headers[...], request.headers.get(...),
// (await headers()).get(...) from next/headers, searchParams, route params.
const REQUEST_INPUT = /\b(?:req|request|ctx(?:\s*\.\s*request)?|c\s*\.\s*req)\s*\.\s*(?:params|query|body|headers|cookies|json|form|formData|get|header)\b|\bheaders\s*\(\s*\)|\bsearchParams\b|\bawait\s+params\b|(?<![\w$.])params\s*\.\s*\w+/;
/**
 * Parameter names in a parameter list such as `(postId: string, { a, b: c }: T)` or
 * `async ({ parsedInput }) `: plain names and the names bound by a destructure.
 */
function paramNames(text) {
  const close = text.lastIndexOf(')');
  if (close === -1) {
    const m = text.match(/([A-Za-z_$][\w$]*)\s*$/);
    return m ? [m[1]] : [];
  }
  let depth = 0;
  let open = -1;
  for (let k = close; k >= 0; k--) {
    if (text[k] === ')') depth++;
    else if (text[k] === '(' && --depth === 0) { open = k; break; }
  }
  if (open === -1) return [];
  const inner = text.slice(open + 1, close);
  const parts = [];
  let d = 0;
  let start = 0;
  for (let k = 0; k < inner.length; k++) {
    const ch = inner[k];
    if ('({[<'.includes(ch)) d++;
    else if (')}]>'.includes(ch)) d--;
    else if (ch === ',' && d === 0) { parts.push(inner.slice(start, k)); start = k + 1; }
  }
  parts.push(inner.slice(start));
  const names = [];
  for (const raw of parts) {
    const part = raw.trim().replace(/^\.\.\./, '');
    if (/^[{[]/.test(part)) {
      let depth2 = 0;
      let end = part.length;
      for (let k = 0; k < part.length; k++) {
        if ('{['.includes(part[k])) depth2++;
        else if ('}]'.includes(part[k]) && --depth2 === 0) { end = k; break; }
      }
      for (const m of part.slice(1, end).matchAll(/([A-Za-z_$][\w$]*)\s*(?=[,}\]=]|$)/g)) names.push(m[1]);
    } else {
      const m = part.match(/^([A-Za-z_$][\w$]*)/);
      if (m) names.push(m[1]);
    }
  }
  return names;
}
// The verified identity on a line: session.user.id, auth.userId, claims.sub, currentUser.id, verifySession().
// A line comparing an argument with one of these (if (userId !== session.user.id)) is a real check.
const VERIFIED_IDENTITY = /\b(?:session|auth|claims|token|jwt|currentUser|viewer|me)\s*\??\.\s*(?:user\s*\??\.\s*)?(?:id|userId|user_id|sub|tenantId|orgId|accountId)\b|\b(?:verifySession|getSession|getServerSession|auth|currentUser|getUser|requireUser)\s*\(\s*\)/;


/** Body range [open, close] of a function named `name` (or the default export when name is null) in a skeleton. */
function functionBodyIn(skeleton, name) {
  let decl;
  if (name) {
    const esc = name.replace(/\$/g, '\\$');
    decl = new RegExp(`\\bfunction\\s+${esc}\\s*\\(|\\b(?:const|let|var)\\s+${esc}\\s*=\\s*(?:async\\s*)?(?:function\\s*\\w*\\s*)?\\(`).exec(skeleton);
  } else {
    decl = /\bexport\s+default\s+(?:async\s+)?function\s*[\w$]*\s*\(/.exec(skeleton);
  }
  if (!decl) return null;
  const [, close] = balancedRange(skeleton, decl.index + decl[0].length - 1);
  const brace = bodyBraceAfter(skeleton, close, { arrow: !/\bfunction\b/.test(decl[0]) });
  return brace === -1 ? null : balancedRange(skeleton, brace);
}

/**
 * Body range of a function declared or exported under `name` in another module's skeleton:
 * function name(   const name = (   exports.name = function (   module.exports.name = (
 */
function exportedFunctionBodyIn(skeleton, name) {
  const esc = name.replace(/\$/g, '\\$');
  const decl = new RegExp(`(?:\\bfunction\\s+${esc}|(?:\\b(?:const|let|var)\\s+${esc}|\\b(?:module\\s*\\.\\s*)?exports\\s*\\.\\s*${esc})\\s*=\\s*(?:async\\s*)?(?:function\\s*[\\w$]*\\s*)?)\\s*\\(`).exec(skeleton);
  if (!decl) return null;
  const [, close] = balancedRange(skeleton, decl.index + decl[0].length - 1);
  const brace = bodyBraceAfter(skeleton, close, { arrow: !/\bfunction\b/.test(decl[0]) });
  return brace === -1 ? null : balancedRange(skeleton, brace);
}

// A middleware that answers 401 / 403, passes control on otherwise and reads the caller's
// identity is an auth check, whatever it is called (appendUserId, isAccounting).
const MW_REJECTS = /\b(?:status|sendStatus|code)\s*\(\s*40[13]\b|\b(?:UNAUTHORIZED|FORBIDDEN)\b|\bUnauthori[sz]ed\w*|\bstatus(?:Code)?\s*[:=]\s*40[13]\b/;
const MW_PASSES = /\bnext\s*\(/;
const MW_IDENTITY = /jwt|token|session|\buser\b|\brole|\bauth|passport|bearer|api[-_]?key/i;

// Middleware that is plainly not authentication: it should not turn a route into "unknown"
const NOT_AUTH_MIDDLEWARE = /^(?:validat\w*|celebrate|checkSchema|(?:body|param|query|check|header|cookie)\s*\(|[\w$.]*upload[\w$]*\s*\.\s*(?:single|array|fields|none|any)\s*\(|multer\b|[\w$.]*(?:rate_?limit|limiter|throttle|slowdown)[\w$]*|cors\b|helmet\b|compression\b|morgan\b|(?:express|bodyParser)\s*\.\s*(?:json|urlencoded|raw|text|static)\b|cache\w*)/i;

// Seed, migration and fixture scripts act on ids they chose themselves: no caller to scope by
const DATA_SCRIPT_PATH = /(?:^|\/)(?:seeds?|seeders?|migrations?|fixtures?)\/|(?:^|\/)[^/]*(?:seed|seeder|migration|fixture|datacreator)[^/]*\.[a-z]+$/i;

// C# attributes, also inside a list: [ApiController, AllowAnonymous]
const CS_AUTHORIZE = /[\[,]\s*Authorize\b/;
const CS_ALLOW_ANONYMOUS = /[\[,]\s*AllowAnonymous\b/;

// Flask / generic Python decorators that require a logged-in caller
const PY_DECORATOR_AUTH = /@[\w.]*(?:login_required|jwt_required|auth_required|roles?_required|roles_accepted|permissions?_required|permissions_accepted|admin_required|requires_auth|fresh_login_required)\b/;

const lineOf = lineAt;

/** Top-level comma positions inside [from, to) of a skeleton string. */
function splitRanges(skeleton, from, to) {
  const ranges = [];
  let depth = 0;
  let start = from;
  for (let i = from; i < to; i++) {
    const ch = skeleton[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) { ranges.push([start, i]); start = i + 1; }
  }
  if (skeleton.slice(start, to).trim()) ranges.push([start, to]);
  return ranges;
}

/**
 * Start of the declaration that ends at `index` (C# attributes / Java annotations included):
 * scans back to the previous ';', '{' or '}' that is not inside an annotation's parentheses,
 * so @Secured({"ROLE_ADMIN"}) does not cut the header short.
 */
function declStart(skeleton, index) {
  let depth = 0;
  const floor = Math.max(0, index - 4000); // attribute / annotation headers are short
  for (let i = index - 1; i >= floor; i--) {
    const ch = skeleton[i];
    if (ch === ')' || ch === ']') depth++;
    else if (ch === '(' || ch === '[') depth--;
    else if (depth <= 0 && (ch === ';' || ch === '{' || ch === '}')) return i + 1;
  }
  return floor;
}

/**
 * Receivers that register Express / Fastify routes in a file: name -> 'express' | 'fastify'.
 * router/app/fastify are always accepted; any other variable counts once it is bound to
 * express(), express.Router(), Router() (with express imported), Fastify() / fastify(),
 * or the require('express') / require('fastify') forms of the same.
 */
function routeReceivers(code, skeleton) {
  const receivers = new Map([['router', 'express'], ['app', 'express'], ['fastify', 'fastify']]);
  const importsExpress = /(?:\bfrom\s*|\brequire\s*\(\s*)['"]express['"]/.test(code);
  const decl = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*[\w$.<>]+\s*)?=\s*(?:await\s+)?(express\s*(?:\.\s*Router\s*)?\(|Router\s*\(|[Ff]astify\s*\(|require\s*\(\s*['"](express|fastify)['"]\s*\)\s*(?:\.\s*Router\s*)?\()/g;
  for (const m of code.matchAll(decl)) {
    if (!/\w/.test(skeleton[m.index])) continue; // inside a string or comment
    if (receivers.has(m[1])) continue;
    const kind = m[3] ? m[3] : /^[Ff]astify/.test(m[2]) ? 'fastify' : 'express';
    if (/^Router/.test(m[2]) && !importsExpress) continue; // another library's Router()
    receivers.set(m[1], kind);
  }
  return receivers;
}

const escapeRe = (s) => s.replace(/[$]/g, '\\$');

/**
 * router.use(auth) / app.use('/prefix', auth) / fastify.addHook guards declared in a JS file.
 * A guard only covers routes registered later on the same receiver, inside the
 * same block (so a hook inside a Fastify plugin or another function's router
 * does not leak out), and under its path prefix when it has one.
 */
function collectExpressGuards(code, skeleton, isAuthName, routerVars, extraAuth, localFunction = null, receivers = routeReceivers(code, skeleton), importedGuard = null) {
  const guards = [];
  const namesOf = (kind) => [...receivers].filter(([, k]) => k === kind).map(([n]) => escapeRe(n)).join('|');
  let blocks = null;
  const scopeOf = (index) => enclosingBlock(blocks || (blocks = braceBlocks(skeleton)), index, skeleton.length);
  const enforcing = (s, e) => guardArgEnforces(skeleton.slice(s, e), code.slice(s, e), isAuthName, extraAuth, localFunction) ||
    Boolean(importedGuard && !NON_ENFORCING.test(code.slice(s, e)) && importedGuard(skeleton.slice(s, e)));

  const hookRe = new RegExp(`(?<![\\w$])(${namesOf('fastify')})\\.addHook\\s*\\(\\s*['"](?:onRequest|preHandler|preValidation)['"]\\s*,`, 'g');
  for (const h of code.matchAll(hookRe)) {
    if (!/\w/.test(skeleton[h.index])) continue;
    const [, end] = balancedRange(skeleton, h.index + h[0].indexOf('('));
    if (enforcing(h.index + h[0].length, end)) {
      guards.push({ receiver: h[1], prefixes: null, index: h.index, scope: scopeOf(h.index), line: lineOf(code, h.index), label: `${h[1]}.addHook(auth)` });
    }
  }
  // app.all('/admin/*', requireAuth) runs the guard for every method under the path, like use
  const useRe = new RegExp(`(?<![\\w$])(${namesOf('express')})\\.(?:use|all)\\s*\\(`, 'g');
  for (const m of skeleton.matchAll(useRe)) {
    const open = m.index + m[0].length - 1;
    const [, end] = balancedRange(skeleton, open);
    const parts = splitRanges(skeleton, open + 1, end);
    if (parts.length === 0) continue;
    const firstSkel = skeleton.slice(parts[0][0], parts[0][1]).trim();
    const firstCode = code.slice(parts[0][0], parts[0][1]).trim();
    let prefixes = null;
    let rest = parts;
    if (/^['"`]/.test(firstSkel)) {
      prefixes = [firstCode.slice(1, -1)];
      rest = parts.slice(1);
    } else if (/^\[/.test(firstSkel) && /['"`]/.test(firstSkel)) {
      prefixes = [...firstCode.matchAll(/['"`]([^'"`]+)['"`]/g)].map(x => x[1]);
      rest = parts.slice(1);
    } else if (/^\//.test(firstSkel)) {
      prefixes = []; // a regex path: cannot tell which routes it covers
      rest = parts.slice(1);
    }
    const locals = routerVars || new Set();
    const middleware = rest.filter(([s, e]) => {
      const t = skeleton.slice(s, e).trim();
      return !(/^\w*(?:Router|Routes|router|routes)$/.test(t) || locals.has(t));
    });
    const guarding = middleware.filter(([s, e]) => enforcing(s, e));
    if (guarding.length === 0) continue;
    // expressjwt(...).unless({ path: [...] }): those paths skip the guard
    const unless = guarding.map(([s, e]) => unlessPaths(code.slice(s, e))).find(Boolean) || null;
    guards.push({ receiver: m[1], prefixes, unless, index: m.index, scope: scopeOf(m.index), line: lineOf(code, m.index) });
  }
  // Identical guards (same receiver, prefixes, exemptions and scope) add nothing: keep the first
  const seen = new Set();
  return guards.filter(g => {
    const key = [g.receiver, JSON.stringify(g.prefixes), JSON.stringify(g.unless || null), g.scope.join(':')].join('|');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/**
 * name -> { prefix, guarded, line } for every FastAPI APIRouter()/FastAPI() and
 * Flask Blueprint()/Flask() declared in a file. A Flask blueprint is guarded
 * when its @bp.before_request hook checks the caller and rejects.
 */
function collectFastApiRouters(code, skeleton, extraAuth) {
  const routers = new Map();
  for (const m of skeleton.matchAll(/\b(\w+)\s*=\s*(?:APIRouter|FastAPI|Blueprint|Flask)\s*\(/g)) {
    const [open, close] = balancedRange(skeleton, m.index + m[0].length - 1);
    const prefix = (code.slice(open, close).match(/\b(?:url_)?prefix\s*=\s*['"]([^'"]*)['"]/) || [])[1] || '';
    const deps = (skeleton.slice(open, close).match(/\bdependencies\s*=\s*\[([\s\S]*?)\]\s*(?:,|$)/) || [])[1] || '';
    routers.set(m[1], { prefix: prefix.replace(/\/$/, ''), guarded: pyHasAuth(deps, pyOptionalSchemes(code), pySchemeNames(code)) || Boolean(extraAuth && extraAuth.test(deps)), line: lineOf(code, m.index) });
  }
  for (const [name, g] of pyHookGuards(code, extraAuth)) {
    const info = routers.get(name);
    if (!info || info.guarded) continue;
    routers.set(name, { ...info, guarded: true, exempts: g.exempts, hook: lineOf(code, g.index) });
  }
  return routers;
}

/**
 * @param file  file descriptor from the walker
 * @param ctx   optional { project, routes }: project-wide auth context and an
 *              array that receives one inventory entry per discovered route
 */
export function scanApiAuth(file, ctx = {}) {
  const findings = [];
  const project = ctx.project || null;
  const relPath = file.relative.replace(/\\/g, '/');
  const recordRoute = (route) => {
    if (Array.isArray(ctx.routes)) ctx.routes.push({ ...route, file: relPath });
  };
  const content = readText(file);
  if (content === null) return findings;

  // Skip test files for auth heuristics
  if (isTestPath(file.relative)) {
    return findings;
  }

  const lines = getLines(file);
  const code = getCode(file);
  const skeleton = getSkeleton(file);

  // Project-declared auth middleware names (config: authIdentifiers) extend the built-in list
  const extraAuth = project?.extraAuth || null;
  const isAuthName = (text) => AUTH_IDENT.test(text) || Boolean(extraAuth && extraAuth.test(text));

  /**
   * True when the body in [start, end] enforces auth: it calls something that
   * rejects on its own, or it reads the caller's identity *and* turns requests
   * away. Reading req.user for a log line, or calling an auth SDK's admin API,
   * is not a check.
   */
  const bodyHasAuth = (start, end, routePath = null) =>
    enforces(skeleton.slice(start, end + 1), code.slice(start, end + 1), start, routePath);

  // Set by the last enforces() call.
  // viaHelper: the check sits in a function the body calls (const owner = await currentUserId()),
  //   declared in this file or imported; names it for the evidence.
  // lateCheck: the body has a check, but only after it has written to the database; line of that write.
  // viaWrapper: { checked, label } of the project function the handler is passed to
  let viaHelper = null;
  let lateCheck = null;
  // doubt: why the check in the body does not cover every anonymous caller (route state 'unknown')
  // floating: a check that is called without await
  let viaWrapper = null;
  let doubt = null;
  let floating = null;
  /** True when the function a handler is passed to turns anonymous callers away: withTeam(async (req) => { ... }) */
  const wrapperChecks = (from, to) => {
    viaWrapper = JS_ROUTE_EXTS.has(file.ext) && project ? helperAuth(project, extraAuth).wrapper(file, skeleton.slice(from, to), code.slice(from, to)) : null;
    if (viaWrapper?.checked) viaHelper = viaWrapper.label;
    return Boolean(viaWrapper?.checked);
  };
  const uncertain = () => Boolean(viaWrapper || doubt);
  const forget = () => { viaHelper = null; lateCheck = null; viaWrapper = null; doubt = null; floating = null; };
  const partlyChecked = () => doubt || `${viaWrapper.label} checks the caller, but not provably on every path to the handler; if it does, list its name under "authIdentifiers"`;
  const helperCheck = (skel, text, options) => JS_ROUTE_EXTS.has(file.ext) ? helperAuth(project, extraAuth).check(file, skel, text, options) : null;
  const enforces = (skel, text, start, routePath = null) => {
    viaHelper = null;
    lateCheck = null;
    doubt = null;
    floating = null;
    const judge = (part, options = {}) => {
      if (bodyEnforces(part, text, extraAuth, { ...(routePath ? { routePath } : {}), ...options })) return true;
      viaHelper = helperCheck(part, text, options);
      return Boolean(viaHelper);
    };
    if (!judge(skel)) {
      const some = JS_ROUTE_EXTS.has(file.ext) ? helperAuth(project, extraAuth).maybe(file, skel, text) : null;
      if (some) doubt = `${some} checks the caller, but not provably on every path; if it does, list its name under "authIdentifiers"`;
      return false;
    }
    const write = JS_ROUTE_EXTS.has(file.ext) ? firstWrite(skel) : null;
    // await db.post.create(...); await requireUser(): the row is there before anyone is turned away
    if (!write || judge(skel.slice(0, write.end), { swallowed: swallowingTries(skel) })) {
      const weak = JS_ROUTE_EXTS.has(file.ext) ? helperAuth(project, extraAuth).weakness(file, skel, text, { ...(routePath ? { routePath } : {}), ...(write ? { swallowed: swallowingTries(skel) } : {}) }, write ? write.end : skel.length) : null;
      if (!weak) return true;
      viaHelper = null;
      if (weak.kind === 'floating') floating = weak.name;
      else if (weak.kind === 'condition') doubt = `the auth check on line ${lineOf(code, start + weak.at)} applies only under a further condition`;
      else if (weak.kind === 'unset') doubt = `the comparison on line ${lineOf(code, start + weak.at)} ${weak.text ? 'accepts "Bearer undefined"' : 'lets a request without a credential through'} while the secret is not set`;
      else doubt = `the database write on line ${lineOf(code, start + weak.at)} runs in a catch or finally block, also when the auth check has failed`;
      return false;
    }
    viaHelper = null;
    lateCheck = lineOf(code, start + write.start);
    return false;
  };
  const noAuthEvidence = () => floating ? `${floating}() is not awaited: the handler goes on before it rejects` : lateCheck ? `auth check runs after the database write on line ${lateCheck}` : 'no auth check found';
  const lateNote = () => doubt ? ` It does contain an auth check, but ${doubt}.` : floating ? ` It does call ${floating}(), but without await, so the handler goes on before the call rejects.` : lateCheck ? ` It does contain an auth check, but the check runs after the database write on line ${lateCheck}.` : '';

  /** Range of the function body that follows a parameter list opening at parenIdx. */
  const bodyAfterParams = (parenIdx) => {
    const [, paramsEnd] = balancedRange(skeleton, parenIdx);
    const brace = bodyBraceAfter(skeleton, paramsEnd);
    return brace === -1 ? null : balancedRange(skeleton, brace);
  };

  /** End of the statement starting at `from`: first `;` or line break at bracket depth 0. */
  const statementEnd = (from) => {
    let depth = 0;
    const max = Math.min(skeleton.length, from + 20000);
    for (let i = from; i < max; i++) {
      const ch = skeleton[i];
      if (ch === '(' || ch === '[' || ch === '{') depth++;
      else if (ch === ')' || ch === ']' || ch === '}') { if (--depth < 0) return i; }
      else if (depth === 0 && (ch === ';' || (ch === '\n' && i > from && !/^\s*[.?:+\-*/|&=,(]/.test(skeleton.slice(i + 1, i + 40)) && !/[=,(+\-*/|&?:]\s*$/.test(skeleton.slice(from, i))))) return i;
    }
    return max;
  };

  /** Body range of a function declared in this file under `name`, or null. */
  const namedFunctionBody = (name) => {
    const esc = name.replace(/\$/g, '\\$');
    const decl = new RegExp(`\\bfunction\\s+${esc}\\s*\\(|\\b(?:const|let|var)\\s+${esc}\\s*=\\s*(?:async\\s*)?(?:function\\s*\\w*\\s*)?\\(`).exec(skeleton);
    if (!decl) return null;
    const open = decl.index + decl[0].length - 1;
    const [, close] = balancedRange(skeleton, open);
    const brace = bodyBraceAfter(skeleton, close, { arrow: !/\bfunction\b/.test(decl[0]) });
    return brace === -1 ? null : balancedRange(skeleton, brace);
  };

  /** Relative imports of this file: local name -> { file: relative path, exported: name | null (default) }. */
  const relativeImports = () => {
    const out = new Map();
    const files = project?.filesByRel;
    if (!files) return out;
    const resolveSpec = (spec) => {
      const base = path.posix.normalize(path.posix.join(path.posix.dirname(relPath), spec));
      return ['', '.ts', '.js', '.tsx', '.jsx', '.mjs', '/index.ts', '/index.js'].map(x => base + x).find(c => files.has(c)) || null;
    };
    for (const m of code.matchAll(/\bimport\s+(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\{([^}]*)\})?\s*from\s*['"](\.[^'"]+)['"]/g)) {
      const target = resolveSpec(m[3]);
      if (!target) continue;
      if (m[1]) out.set(m[1], { file: target, exported: null });
      for (const part of (m[2] || '').split(',')) {
        const [orig, alias] = part.trim().split(/\s+as\s+/);
        if (orig) out.set((alias || orig).trim(), { file: target, exported: orig.trim() });
      }
    }
    return out;
  };

  /** relativeImports plus namespace imports and CommonJS: const x = require('./x'), const { a, b: c } = require('./x'). */
  let moduleBindings = null;
  const importedBindings = () => {
    if (moduleBindings) return moduleBindings;
    moduleBindings = relativeImports();
    const files = project?.filesByRel;
    if (!files) return moduleBindings;
    const resolveSpec = (spec) => {
      const base = path.posix.normalize(path.posix.join(path.posix.dirname(relPath), spec));
      return ['', '.ts', '.js', '.tsx', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.js'].map(x => base + x).find(c => files.has(c)) || null;
    };
    for (const m of code.matchAll(/\bimport\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s*from\s*['"](\.[^'"]+)['"]/g)) {
      const target = resolveSpec(m[2]);
      if (target) moduleBindings.set(m[1], { file: target, exported: null });
    }
    for (const m of code.matchAll(/\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]*)\})\s*=\s*require\s*\(\s*['"](\.[^'"]+)['"]\s*\)/g)) {
      const target = resolveSpec(m[3]);
      if (!target) continue;
      if (m[1]) moduleBindings.set(m[1], { file: target, exported: null });
      for (const part of (m[2] || '').split(',')) {
        const [orig, alias] = part.trim().split(/\s*:\s*/);
        if (orig) moduleBindings.set((alias || orig).trim(), { file: target, exported: orig.trim() });
      }
    }
    return moduleBindings;
  };

  /**
   * True when a middleware argument (name, obj.name, or a call of either) is defined in another
   * project file and its body rejects unauthenticated callers. Judged by the body, not the name.
   */
  const importedBodyMemo = new Map();
  /** Body of the function a `name`, `obj.name` or call of either refers to in another project file: { skel, code, file } or null. */
  const importedBody = (argSkel) => {
    const m = String(argSkel).trim().match(/^([A-Za-z_$][\w$]*)(?:\s*\.\s*([A-Za-z_$][\w$]*))?\s*(?:\([\s\S]*\))?$/);
    if (!m) return null;
    const key = m[1] + '.' + (m[2] || '');
    if (importedBodyMemo.has(key)) return importedBodyMemo.get(key);
    let body = null;
    const binding = importedBindings().get(m[1]);
    const f = binding ? project.filesByRel.get(binding.file) : null;
    const tSkel = f ? getSkeleton(f) : '';
    if (tSkel) {
      let fnName = m[2] || binding.exported;
      if (!fnName) fnName = (tSkel.match(/\bmodule\s*\.\s*exports\s*=\s*([A-Za-z_$][\w$]*)\s*(?:;|$)/m) || tSkel.match(/\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*(?:;|$)/m) || [])[1];
      const range = fnName ? exportedFunctionBodyIn(tSkel, fnName) : functionBodyIn(tSkel, null);
      if (range) body = { skel: tSkel.slice(range[0], range[1] + 1), code: getCode(f).slice(range[0], range[1] + 1), file: binding.file };
    }
    importedBodyMemo.set(key, body);
    return body;
  };
  const importedGuard = (argSkel) => {
    const body = importedBody(argSkel);
    return Boolean(body) && (bodyEnforces(body.skel, body.code, extraAuth) ||
      (MW_REJECTS.test(body.code) && MW_PASSES.test(body.skel) && MW_IDENTITY.test(body.skel)));
  };
  /**
   * File of an imported route handler whose own body rejects anonymous callers, or null. Wrappers
   * such as asyncHandler(updateProfile()) are looked through. Only an identity check counts here:
   * a handler answering 401 for a wrong answer or key is not authentication.
   */
  const importedHandlerAuth = (argSkel) => {
    let t = String(argSkel).trim();
    for (let k = 0; k < 3; k++) {
      const w = t.match(/^(?:[A-Za-z_$][\w$]*\s*\.\s*)?(?:asyncHandler|catchAsync|catchErrors|tryCatch|wrap\w*|handle\w*)\s*\(([\s\S]+)\)$/i);
      if (!w) break;
      t = w[1].trim();
    }
    const body = importedBody(t);
    return body && bodyEnforces(body.skel, body.code, extraAuth) ? body.file : null;
  };

  /** Relative path of the imported function's file when its body enforces auth, otherwise null. */
  const delegateEnforces = ({ file: target, exported }) => {
    const f = project.filesByRel.get(target);
    const tSkel = f ? getSkeleton(f) : '';
    if (!tSkel) return null;
    const range = functionBodyIn(tSkel, exported);
    if (!range) return null;
    return bodyEnforces(tSkel.slice(range[0], range[1] + 1), getCode(f).slice(range[0], range[1] + 1), extraAuth) ? target : null;
  };

  /** A middleware declared in this file, judged by its body: { skel, code } or null. */
  const localFunction = (name) => {
    const body = namedFunctionBody(name);
    return body ? { skel: skeleton.slice(body[0], body[1] + 1), code: code.slice(body[0], body[1] + 1) } : null;
  };

  // 1. Next.js App Router route handlers: app/**/route.(ts|js), not only under app/api
  const appRouteMatch = JS_ROUTE_EXTS.has(file.ext) ? relPath.match(/(?:^|\/)app\/((?:[^/]+\/)*?)route\.(?:ts|js|mjs)$/) : null;
  if (appRouteMatch) {
    const routeUrl = ('/' + appRouteMatch[1]).replace(/\/$/, '') || '/';
    const isAdmin = ADMIN_ROUTE_PATTERNS.some(p => p.test(routeUrl));
    const METHODS = /^(GET|POST|PUT|DELETE|PATCH)$/;

    /** export const GET = [wrapper(] async (...) => {} | listUsers  — only this statement is read */
    const constHandlerAuth = (m) => {
      const after = m.index + m[0].length;
      return constHandlerBodyAuth(m) || wrapperChecks(after, statementEnd(after));
    };
    const constHandlerBodyAuth = (m) => {
      const after = m.index + m[0].length;
      const stmtEnd = statementEnd(after);
      const init = skeleton.slice(after, stmtEnd);
      const firstParen = init.indexOf('(');
      const wrapper = firstParen === -1 ? init : init.slice(0, firstParen);
      // Auth.js v5 auth(handler) only fills in req.auth; the handler still has to check it
      const wrapped = isAuthName(wrapper) && !/^\s*auth\s*$/.test(wrapper) && !NON_ENFORCING.test(code.slice(after, stmtEnd));
      if (wrapped) return true;
      const arrow = init.indexOf('=>');
      if (arrow !== -1) {
        const brace = skeleton.indexOf('{', after + arrow);
        if (brace !== -1 && brace < stmtEnd && brace - (after + arrow) < 20) {
          const [s, e] = balancedRange(skeleton, brace);
          return bodyHasAuth(s, e, routeUrl);
        }
        return false;
      }
      // export const GET = auth(function GET(req) { ... })
      const fn = init.search(/\bfunction\b/);
      if (fn !== -1) {
        const paren = skeleton.indexOf('(', after + fn);
        const b = paren !== -1 && paren < stmtEnd ? bodyAfterParams(paren) : null;
        return b ? bodyHasAuth(b[0], b[1], routeUrl) : false;
      }
      const name = (init.match(/^\s*([A-Za-z_$][\w$]*)\s*$/) || [])[1];
      const body = name ? namedFunctionBody(name) : null;
      return body ? bodyHasAuth(body[0], body[1], routeUrl) : false;
    };
    const namedAuth = (name) => {
      const body = namedFunctionBody(name);
      return body ? bodyHasAuth(body[0], body[1], routeUrl) : false;
    };

    // export [async] function GET() {} | export const GET = ... | export { handler as POST }
    const handlers = [];
    for (const m of skeleton.matchAll(/\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)\s*\(/g)) {
      handlers.push({ method: m[1], index: m.index, judge: () => { const b = bodyAfterParams(m.index + m[0].length - 1); return b ? bodyHasAuth(b[0], b[1], routeUrl) : false; } });
    }
    for (const m of skeleton.matchAll(/\bexport\s+const\s+(GET|POST|PUT|DELETE|PATCH)\s*=/g)) {
      handlers.push({ method: m[1], index: m.index, judge: () => constHandlerAuth(m) });
    }
    for (const m of skeleton.matchAll(/\bexport\s*\{([^}]*)\}(?!\s*from\b)/g)) {
      for (const part of m[1].split(',')) {
        const a = part.trim().match(/^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/);
        const method = a ? (a[2] || a[1]) : null;
        if (a && METHODS.test(method)) handlers.push({ method, index: m.index, judge: () => namedAuth(a[1]) });
      }
    }
    handlers.sort((x, y) => x.index - y.index);
    for (const h of handlers) {
      const method = h.method;
      const lineNo = lineOf(code, h.index);
      forget();
      const inHandler = h.judge();
      const helper = inHandler ? viaHelper : null;
      const noAuth = noAuthEvidence();
      const note = lateNote();

      const mw = inHandler ? null : findNextMiddlewareGuard(project, relPath, routeUrl);
      const hasAuth = inHandler || mw?.state === 'protected';
      const isUnknown = !hasAuth && (mw?.state === 'unknown' || uncertain());
      recordRoute({
        method, path: routeUrl, line: lineNo, framework: 'Next.js',
        auth: hasAuth ? 'protected' : isUnknown ? 'unknown' : 'unprotected',
        // Next.js does not treat Proxy (middleware) as an authorization boundary: a route whose only
        // check is there is open to any request that gets past it.
        ...(hasAuth && !inHandler ? { proxyOnly: true } : {}),
        evidence: inHandler ? (helper ? `auth check in ${helper}` : 'auth check in handler')
          : hasAuth ? `middleware (${mw.file})`
          : uncertain() ? partlyChecked()
          : isUnknown ? `middleware (${mw.file}): ${mw.reason}`
          : noAuth
      });

      if (isAdmin && !hasAuth) {
        findings.push({
          ruleId: 'AUTH-001',
          severity: 'CRITICAL',
          title: `Shadow Admin Route Missing Authentication: ${method} ${routeUrl}`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          ...(isUnknown ? { confidence: 'LOW' } : {}),
          description: `Route "${routeUrl}" contains administrative keywords but executes without authentication or role validation checks.`,
          remediation: `Add session or token validation at the beginning of the handler: const session = await auth(); if (!session?.user?.isAdmin) return new Response('Unauthorized', { status: 401 });`
        });
      } else if (!hasAuth && MUTATING_METHODS.has(method)) {
        if (!isPublicByDesign(routeUrl)) {
          const signup = looksLikeRegistration(method, routeUrl);
          findings.push({
            ruleId: 'AUTH-002',
            severity: signup ? 'MEDIUM' : 'HIGH',
            title: `State-Modifying Route Without Auth: ${method} ${routeUrl}`,
            file: relPath,
            line: lineNo,
            snippet: lines[lineNo - 1]?.trim(),
            ...(signup || uncertain() ? { confidence: 'LOW' } : {}),
            description: `State-altering endpoint "${method} ${routeUrl}" lacks obvious authentication or session verification logic.` + note + (signup ? REGISTRATION_NOTE : ''),
            remediation: `Verify the requesting user's session before performing database mutations.`
          });
        }
      }
    }
  }

  // 1b. Next.js Pages Router API routes: pages/api/**, one default-exported handler for every method
  const pagesMatch = relPath.match(/(?:^|\/)(?:src\/)?pages\/(api(?:\/.+)?)\.(?:ts|js|mjs|tsx|jsx)$/);
  if (pagesMatch && JS_ROUTE_EXTS.has(file.ext)) {
    const routeUrl = '/' + pagesMatch[1].replace(/\/index$/, '');
    const isAdmin = ADMIN_ROUTE_PATTERNS.some(p => p.test(routeUrl));
    const def = /\bexport\s+default\s+/.exec(skeleton);
    if (def) {
      const after = def.index + def[0].length;
      const lineNo = lineOf(code, def.index);
      let body = null;
      let wrapped = false;
      const fn = skeleton.slice(after, after + 200).match(/^(?:async\s+)?function\s*[\w$]*\s*\(/);
      if (fn) {
        body = bodyAfterParams(after + fn[0].length - 1);
      } else {
        const end = statementEnd(after);
        const init = skeleton.slice(after, end);
        const arrow = init.indexOf('=>');
        const paren = init.indexOf('(');
        const callee = paren === -1 ? '' : init.slice(0, paren).trim();
        if (callee && /^[\w$.]+$/.test(callee) && !/^async$/.test(callee)) {
          // export default withAuth(handler) / withApiAuthRequired(async function (req, res) {...})
          wrapped = isAuthName(callee) && !NON_ENFORCING.test(code.slice(after, end));
          const inner = init.slice(paren + 1).match(/^\s*([A-Za-z_$][\w$]*)\s*[),]/);
          if (inner) body = namedFunctionBody(inner[1]);
          else if (arrow !== -1) {
            const brace = skeleton.indexOf('{', after + arrow);
            if (brace !== -1 && brace < end) body = balancedRange(skeleton, brace);
          } else {
            const f = init.indexOf('function');
            if (f !== -1) body = bodyAfterParams(skeleton.indexOf('(', after + f));
          }
        } else if (arrow !== -1) {
          const brace = skeleton.indexOf('{', after + arrow);
          if (brace !== -1 && brace < end) body = balancedRange(skeleton, brace);
        } else {
          const name = (init.match(/^\s*([A-Za-z_$][\w$]*)\s*$/) || [])[1];
          if (name) body = namedFunctionBody(name);
        }
      }
      // Branches per method: if (req.method === 'POST') { ... } / case 'POST': ...
      // A check inside one branch protects that method only.
      const bodyCode = body ? code.slice(body[0], body[1] + 1) : '';
      const branches = new Map(); // method -> [start, end] (absolute)
      if (body) {
        // req.method, or a variable taken from it: const { method } = req
        for (const m of bodyCode.matchAll(/\bif\s*\(\s*(?:[A-Za-z_$][\w$]*\.)?method\s*===?\s*['"](GET|POST|PUT|DELETE|PATCH)['"]\s*\)\s*\{/g)) {
          const open = body[0] + m.index + m[0].length - 1;
          if (!branches.has(m[1])) branches.set(m[1], balancedRange(skeleton, open));
        }
        const cases = [...bodyCode.matchAll(/\bcase\s+['"](GET|POST|PUT|DELETE|PATCH)['"]\s*:|\bdefault\s*:/g)];
        cases.forEach((m, i) => {
          if (!m[1] || branches.has(m[1])) return;
          const from = body[0] + m.index + m[0].length;
          const to = i + 1 < cases.length ? body[0] + cases[i + 1].index : body[1];
          branches.set(m[1], [from, to]);
        });
      }
      // Code outside every method branch applies to all methods
      let outsideSkel = body ? skeleton.slice(body[0], body[1] + 1) : '';
      let outsideCode = bodyCode;
      for (const [s, e] of branches.values()) {
        const a = s - body[0];
        const b = e - body[0] + 1;
        outsideSkel = outsideSkel.slice(0, a) + ' '.repeat(b - a) + outsideSkel.slice(b);
        outsideCode = outsideCode.slice(0, a) + ' '.repeat(b - a) + outsideCode.slice(b);
      }
      forget();
      const inHandler = wrapped || (body ? enforces(outsideSkel, outsideCode, body[0], routeUrl) : false) || (!fn && wrapperChecks(after, statementEnd(after)));
      const helper = viaHelper;
      const noAuth = noAuthEvidence();
      const note = lateNote();
      const branchAuth = (method) => {
        const r = branches.get(method);
        return r ? bodyHasAuth(r[0], r[1], routeUrl) : false;
      };
      const mw = inHandler ? null : findNextMiddlewareGuard(project, relPath, routeUrl);
      const hasAuth = inHandler || mw?.state === 'protected';
      const isUnknown = !hasAuth && (mw?.state === 'unknown' || uncertain());
      const partly = uncertain() ? partlyChecked() : null;

      // Methods the handler branches on; requests that match no branch usually fall through to GET
      const found = [...new Set([...bodyCode.matchAll(/\bmethod\s*[!=]==?\s*['"](GET|POST|PUT|DELETE|PATCH)['"]|\bcase\s+['"](GET|POST|PUT|DELETE|PATCH)['"]/g)].map(m => m[1] || m[2]))];
      const methods = found.length === 0 ? ['ANY'] : (found.includes('GET') || /\b405\b/.test(bodyCode) ? found : [...found, 'GET']);
      // A method branch that only hands off to an imported function: case 'DELETE': return deleteComment(req, res)
      const delegated = new Map();
      const doubts = new Map(); // method -> why its check may not cover everyone
      const handedTo = (name, to) => {
        const verdict = helperAuth(project, extraAuth).handler(file, name);
        for (const method of verdict ? to : []) {
          if (verdict.checked) delegated.set(method, verdict.label);
          else doubts.set(method, `${verdict.label} checks the caller, but not provably on every path; if it does, list its name under "authIdentifiers"`);
        }
      };
      if (!hasAuth && bodyCode) {
        const imports = relativeImports();
        for (const m of bodyCode.matchAll(/(?:\bcase\s+['"](GET|POST|PUT|DELETE|PATCH)['"]\s*:|\bmethod\s*===?\s*['"](GET|POST|PUT|DELETE|PATCH)['"]\s*\)\s*\{?)\s*(?:return\s+)?(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(\s*req\b/g)) {
          const target = imports.get(m[3]);
          const verdict = target ? delegateEnforces(target) : null;
          if (verdict) delegated.set(m[1] || m[2], verdict);
          else handedTo(m[3], [m[1] || m[2]]);
        }
        // if (req.method !== 'POST') return res.status(405).end(); return postHandler(req, res);
        const last = bodyCode.match(/\breturn\s+(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(\s*req\b[^;{}]*;?\s*\}$/);
        if (last && branches.size === 0 && !/\bawait\b/.test(bodyCode.slice(0, last.index)) && !firstWrite(skeleton.slice(body[0], body[0] + last.index))) handedTo(last[1], methods);
      }
      for (const method of methods) {
        if (hasAuth || delegated.has(method)) continue;
        doubt = null;
        if (branchAuth(method)) delegated.set(method, 'the ' + method + ' branch');
        else if (doubt) doubts.set(method, doubt);
      }
      for (const method of methods) {
        const viaDelegate = delegated.get(method) || null;
        const methodAuth = hasAuth || Boolean(viaDelegate);
        recordRoute({
          method, path: routeUrl, line: lineNo, framework: 'Next.js Pages Router',
          auth: methodAuth ? 'protected' : isUnknown || doubts.has(method) ? 'unknown' : 'unprotected',
          ...(hasAuth && !inHandler ? { proxyOnly: true } : {}),
          evidence: inHandler ? (wrapped ? 'auth wrapper on handler' : helper ? `auth check in ${helper}` : 'auth check in handler')
            : hasAuth ? `middleware (${mw.file})`
            : viaDelegate ? `auth check in ${viaDelegate}`
            : partly || doubts.has(method) ? partly || doubts.get(method)
            : isUnknown ? `middleware (${mw.file}): ${mw.reason}`
            : noAuth
        });
      }
      const unguarded = methods.filter(m => !delegated.has(m));
      if (isAdmin && !hasAuth && unguarded.length > 0) {
        findings.push({
          ruleId: 'AUTH-001',
          severity: 'CRITICAL',
          title: `Shadow Admin Route Missing Authentication: ${methods.join('/')} ${routeUrl}`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          ...(isUnknown ? { confidence: 'LOW' } : {}),
          description: `Route "${routeUrl}" contains administrative keywords but executes without authentication or role validation checks.`,
          remediation: `Check the session at the start of the handler: const session = await getServerSession(req, res, authOptions); if (!session) return res.status(401).end();`
        });
      } else if (!hasAuth) {
        const mutating = unguarded.filter(m => ['POST', 'PUT', 'DELETE'].includes(m));
        if (mutating.length && !/login|register|signup|forgot|webhook|callback|health/i.test(routeUrl)) {
          findings.push({
            ruleId: 'AUTH-002',
            severity: 'HIGH',
            title: `State-Modifying Route Without Auth: ${mutating.join('/')} ${routeUrl}`,
            file: relPath,
            line: lineNo,
            snippet: lines[lineNo - 1]?.trim(),
            ...(isUnknown || mutating.every(m => doubts.has(m)) ? { confidence: 'LOW' } : {}),
            description: `State-altering endpoint "${mutating.join('/')} ${routeUrl}" lacks obvious authentication or session verification logic.` + note,
            remediation: `Verify the requesting user's session before performing database mutations.`
          });
        }
      }
    }
  }

  // Owner-named parameters of each Server Action ({ from, to, names }, 0-based lines of the body).
  // The caller picks every argument, so `if (post.authorId !== userId)` with userId an argument
  // checks nothing.
  const actionOwnerParams = [];
  // 2. Next.js Server Actions ('use server')
  if (JS_ROUTE_EXTS.has(file.ext) && /(?:^|[\n;{])\s*['"]use server['"]/.test(code)) {
    // export async function x() {} | export const x = async () => {} | export const x = client.action(async () => {})
    const actions = [];
    for (const m of skeleton.matchAll(/\bexport\s+async\s+function\s+([a-zA-Z0-9_$]+)\s*\(/g)) {
      const open = m.index + m[0].length - 1;
      const body = bodyAfterParams(open);
      actions.push({ name: m[1], index: m.index, body, params: skeleton.slice(open, body ? body[0] : open) });
    }
    for (const m of skeleton.matchAll(/\bexport\s+const\s+([a-zA-Z0-9_$]+)\s*(?::[^=]+)?=\s*/g)) {
      const after = m.index + m[0].length;
      const end = statementEnd(after);
      const init = skeleton.slice(after, end);
      const arrow = init.search(/=>|\bfunction\b/);
      if (arrow === -1) continue;
      const brace = skeleton.indexOf('{', after + arrow);
      // Wrappers such as next-safe-action's .action(...) keep their auth in the client chain: treat it like a wrapper name
      const chain = init.slice(0, arrow);
      actions.push({
        name: m[1], index: m.index,
        body: brace !== -1 && brace < end ? balancedRange(skeleton, brace) : null,
        params: init.slice(0, arrow),
        value: [after, end],
        wrapped: isAuthName(chain) && !NON_ENFORCING.test(code.slice(after, after + arrow))
      });
    }
    actions.sort((x, y) => x.index - y.index);
    for (const act of actions) {
      const fnName = act.name;
      const lineNo = lineOf(code, act.index);
      const body = act.body;
      const bodySkel = body ? skeleton.slice(body[0], body[1] + 1) : '';

      if (body) {
        const names = [...new Set((act.params || '').match(/[A-Za-z_$][\w$]*/g) || [])].filter(n => ACTION_OWNER_PARAM.test(n));
        const params = paramNames(act.params || '');
        if (names.length || params.length) actionOwnerParams.push({ sig: lineOf(code, act.index) - 1, from: lineOf(code, body[0]) - 1, to: lineOf(code, body[1]) - 1, names, params });
      }
      const hasMutation = /\bprisma\.|\bdb\.|\bquery\s*\(|delete|update|create|insert/i.test(bodySkel);
      forget();
      const hasAuth = Boolean(act.wrapped) || (body ? bodyHasAuth(body[0], body[1]) : false) || (act.value ? wrapperChecks(...act.value) : false);

      recordRoute({
        method: 'ACTION', path: fnName + '()', line: lineNo, framework: 'Next.js Server Action',
        auth: hasAuth ? 'protected' : uncertain() ? 'unknown' : 'unprotected',
        evidence: viaHelper ? `auth check in ${viaHelper}` : hasAuth ? 'auth check in action' : uncertain() ? partlyChecked() : noAuthEvidence()
      });

      if (hasMutation && !hasAuth && !/login|signin|register|signup/i.test(fnName)) {
        findings.push({
          ruleId: 'AUTH-004',
          severity: 'HIGH',
          title: `Server Action Performs Mutation Without Auth Check: ${fnName}()`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          ...(uncertain() ? { confidence: 'LOW' } : {}),
          description: `Server Action "${fnName}" mutates data but does not verify caller session/authentication. Server Actions are publicly invokable RPCs.` + lateNote(),
          remediation: `Always verify identity: const user = await getCurrentUser(); if (!user) throw new Error('Unauthorized');`
        });
      }
    }
  }

  // 3. Express / Fastify routes: (router|app|fastify).(get|post|put|delete|patch)('/path', ...middleware, handler)
  const receivers = JS_ROUTE_EXTS.has(file.ext) ? routeReceivers(code, skeleton) : null;
  const receiverNames = receivers ? [...receivers.keys()].map(escapeRe).join('|') : '';
  if (receivers && new RegExp(`(?<![\\w$])(?:${receiverNames})\\s*\\.\\s*(?:get|post|put|delete|patch|route)\\s*\\(`, 'i').test(code)) {
    const expressGuards = collectExpressGuards(code, skeleton, isAuthName, project?.expressRouterVars?.get(relPath), extraAuth, localFunction, receivers, importedGuard);
    const mountPrefix = project?.expressMountPrefixes?.get(relPath) || '';
    const mountGuard = project?.expressMountGuards?.get(relPath) || null;
    const fileRateLimit = RATE_LIMIT_SIGNALS.some(s => s.test(skeleton));
    const projectRateLimits = project?.expressRateLimits || { global: false, prefixes: [] };
    const clientSide = CLIENT_SIDE_FILE.test(code);
    // Express runs every registration of a method and path in order: app.post('/x', requireAuth)
    // guards a later app.post('/x', handler), and the route is one endpoint, reported once.
    const chainAuthLine = new Map();
    const reportedMutation = new Set();
    // Route sites: app.get('/p', ...mw, handler)  and  router.route('/p').get(...mw, handler).delete(handler)
    const sites = [];
    const isGuardArg = (arg) => (guardArgEnforces(arg.text, code.slice(arg.start, arg.end), isAuthName, extraAuth, localFunction) ||
      (!NON_ENFORCING.test(code.slice(arg.start, arg.end)) && importedGuard(arg.text))) && !unlessPaths(code.slice(arg.start, arg.end));
    for (const m of code.matchAll(new RegExp(`(?<![\\w$])(${receiverNames})\\.(get|post|put|delete|patch)\\s*\\(\\s*['"\`]([^'"\`\\n]+)['"\`]\\s*,`, 'g'))) {
      // The same text inside a string literal (docs, examples) is blank in the skeleton
      if (skeleton[m.index] !== code[m.index] || !/\w/.test(skeleton[m.index])) continue;
      sites.push({ receiver: m[1], method: m[2], localPath: m[3], index: m.index, open: m.index + m[0].indexOf('('), pathInArgs: true });
    }
    for (const m of code.matchAll(new RegExp(`(?<![\\w$])(${receiverNames})\\s*\\.\\s*route\\s*\\(\\s*['"\`]([^'"\`\\n]+)['"\`]\\s*\\)`, 'g'))) {
      if (!/\w/.test(skeleton[m.index]) || receivers.get(m[1]) !== 'express') continue;
      let pos = m.index + m[0].length;
      // .all(requireAuth) runs before every verb chained after it, like inline middleware
      let allGuard = false;
      for (;;) {
        const call = skeleton.slice(pos).match(/^\s*\.\s*(get|post|put|delete|patch|all)\s*\(/);
        if (!call) break;
        const open = pos + call[0].length - 1;
        const close = balancedRange(skeleton, open)[1];
        if (call[1] === 'all') {
          const args = splitRanges(skeleton, open + 1, close).map(([s, e]) => ({ start: s, end: e, text: skeleton.slice(s, e) }));
          allGuard = allGuard || args.some(isGuardArg);
        } else {
          sites.push({ receiver: m[1], method: call[1], localPath: m[2], index: pos + call[0].indexOf(call[1]), open, pathInArgs: false, allGuard });
        }
        pos = close + 1;
      }
    }
    // fastify.route({ method: 'POST', url: '/x', preHandler: [auth], handler })
    for (const m of skeleton.matchAll(new RegExp(`(?<![\\w$])(${receiverNames})\\s*\\.\\s*route\\s*\\(\\s*\\{`, 'g'))) {
      const open = m.index + m[0].lastIndexOf('(');
      const optionsCode = code.slice(open + 1, balancedRange(skeleton, open)[1]);
      const url = (optionsCode.match(/\b(?:url|path)\s*:\s*['"`]([^'"`\n]+)['"`]/) || [])[1];
      const methods = (optionsCode.match(/\bmethod\s*:\s*(\[[^\]]*\]|['"`]\w+['"`])/) || [])[1];
      if (!url || !methods) continue;
      for (const [, name] of methods.matchAll(/['"`](\w+)['"`]/g)) {
        if (/^(?:get|post|put|delete|patch)$/i.test(name)) sites.push({ receiver: m[1], method: name.toLowerCase(), localPath: url, index: m.index, open, pathInArgs: false, options: true });
      }
    }
    sites.sort((x, y) => x.index - y.index);
    const lastSiteOf = new Map(); // route key -> offset of its last registration
    for (const site of sites) lastSiteOf.set(`${site.receiver} ${site.method.toUpperCase()} ${site.localPath}`, site.index);
    for (const site of sites) {
      const expMatch = { index: site.index };
      const receiver = site.receiver;
      const method = site.method.toUpperCase();
      const localPath = site.localPath;
      const routePath = mountPrefix && !localPath.startsWith(mountPrefix + '/') ? (mountPrefix + (localPath === '/' ? '' : localPath)) : localPath;
      const lineNo = lineOf(code, expMatch.index);
      const isAdmin = ADMIN_ROUTE_PATTERNS.some(p => p.test(routePath));

      // Arguments are (path, ...middleware, handler): only the middle ones can be auth middleware.
      // The handler counts only when it is a wrapper call such as requireAuth(handler).
      const [open, close] = balancedRange(skeleton, site.open);
      const args = splitRanges(skeleton, open + 1, close).map(([s, e]) => ({ start: s, end: e, text: skeleton.slice(s, e) }));
      // A route options object is judged through its hook keys, like middleware
      const middlewares = site.options ? args.slice(0, 1) : site.pathInArgs ? args.slice(1, -1) : args.slice(0, -1);
      // app.get(path, handler) needs two arguments; a chained .get(handler) after router.route(path) needs one
      const handler = site.options ? null : args.length > (site.pathInArgs ? 1 : 0) ? args[args.length - 1] : null;
      const handlerIsInline = handler ? /=>|\bfunction\b/.test(handler.text) : false;
      // login() / register() as the only argument is the public handler itself, not a guard factory
      const wrappedHandler = handler && !handlerIsInline && /^\s*[\w$.]+\s*\(/.test(handler.text) &&
        !/(?:^|\.)\s*(?:log_?in|sign_?in|sign_?up|register|log_?out)\s*\(\s*\)\s*$/i.test(handler.text.trim()) &&
        !NON_ENFORCING.test(code.slice(handler.start, handler.end)) &&
        isAuthName(handler.text.slice(0, handler.text.indexOf('(')));
      // app.post('/cards', requireAuth) followed by app.post('/cards', handler): the only argument is
      // middleware. Without a later registration it is the handler itself (authHandler.resetPw).
      const loneGuard = Boolean(handler) && !handlerIsInline && site.pathInArgs && args.length === 2 &&
        ((lastSiteOf.get(`${receiver} ${method} ${localPath}`) > site.index && isGuardArg(handler)) ||
          (!NON_ENFORCING.test(code.slice(handler.start, handler.end)) && importedGuard(handler.text)));
      const inChain = Boolean(wrappedHandler) || Boolean(site.allGuard) || loneGuard || middlewares.some(isGuardArg);

      const guard = inChain ? null : expressGuards.find(g =>
        g.receiver === receiver && g.index < expMatch.index &&
        g.scope[0] < expMatch.index && expMatch.index < g.scope[1] &&
        (!g.prefixes || g.prefixes.some(p => prefixCovers(p, localPath, { caseInsensitive: true }))) &&
        !(g.unless && (g.unless.unresolved || (g.unless.methods || []).includes(method) || g.unless.paths.some(p => p.toLowerCase() === localPath.toLowerCase() || p.toLowerCase() === routePath.toLowerCase()))));

      let inBody = false;
      forget();
      if (!inChain && !guard && site.options) {
        const h = /\bhandler\s*(?::\s*(?:async\s*)?(?:function\b[^{]*|\([^)]*\)\s*=>\s*|[\w$]+\s*=>\s*)|\([^)]*\)\s*)\{/.exec(skeleton.slice(open, close));
        if (h) {
          const [s, e] = balancedRange(skeleton, open + h.index + h[0].length - 1);
          inBody = bodyHasAuth(s, e, routePath);
        }
      }
      if (!inChain && !guard && handlerIsInline) {
        const arrow = skeleton.slice(handler.start, handler.end).search(/=>|\bfunction\b/);
        const brace = skeleton.indexOf('{', handler.start + arrow);
        if (brace !== -1 && brace < handler.end) {
          const [s, e] = balancedRange(skeleton, brace);
          inBody = bodyHasAuth(s, e, routePath);
        }
      }

      // Not for sign-in style paths: a login or verification handler rejects bad credentials, not anonymous callers
      const handlerFile = !inChain && !guard && !inBody && handler && !handlerIsInline && !isPublicByDesign(routePath) ? importedHandlerAuth(handler.text) : null;
      if (handlerFile) inBody = true;
      const routeKey = `${receiver} ${method} ${localPath}`;
      const earlierAuth = !inChain && !guard && !inBody ? chainAuthLine.get(routeKey) : undefined;
      if (inChain && !chainAuthLine.has(routeKey)) chainAuthLine.set(routeKey, lineNo);
      const hasAuth = inChain || Boolean(guard) || inBody || Boolean(earlierAuth) || Boolean(mountGuard);
      // Middleware is present but none of it is recognised as auth: say so instead of guessing
      const unknownMiddleware = hasAuth || site.options ? [] : middlewares.filter(arg => !NOT_AUTH_MIDDLEWARE.test(arg.text.trim()) && !NON_ENFORCING.test(code.slice(arg.start, arg.end)))
        .map(arg => arg.text.trim().replace(/\s+/g, ' ').slice(0, 40)).filter(Boolean);
      const isUnknown = unknownMiddleware.length > 0 || (!hasAuth && Boolean(doubt));
      const unknownNote = unknownMiddleware.length ? ` Its middleware (${unknownMiddleware.join(', ')}) is not recognised as authentication; if it is, list its name under "authIdentifiers" in .authwardenrc.json.` : isUnknown ? lateNote() : '';
      recordRoute({
        method, path: routePath, line: lineNo, framework: receivers.get(receiver) === 'fastify' ? 'Fastify' : 'Express',
        auth: hasAuth ? 'protected' : isUnknown ? 'unknown' : 'unprotected',
        evidence: inChain ? 'auth middleware in route chain'
          : guard ? `${guard.label || `${guard.receiver}.use(${guard.prefixes ? `'${guard.prefixes.join("', '")}', ` : ''}auth)`} at line ${guard.line}`
          : handlerFile ? `auth check in handler body (${handlerFile})`
          : inBody ? 'auth check in handler body'
          : earlierAuth ? `auth middleware on an earlier registration of this route (line ${earlierAuth})`
          : mountGuard ? mountGuard
          : unknownMiddleware.length ? `middleware not recognised as auth: ${unknownMiddleware.join(', ')}`
          : doubt ? doubt
          : lateCheck || floating ? noAuthEvidence()
          : 'no auth middleware found'
      });
      const isLoginOrAuth = /(?:^|\/)(?:auth\/)?(?:login|signin|token|authenticate|password\/reset)(?:\/|$)/i.test(routePath) && !/crawl|operator|live-login/i.test(routePath);

      if (isAdmin && !hasAuth) {
        findings.push({
          ruleId: 'AUTH-001',
          severity: 'CRITICAL',
          title: `Express Admin Endpoint Missing Auth Middleware: ${method} ${routePath}`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          ...(isUnknown ? { confidence: 'LOW' } : {}),
          description: `Express endpoint "${routePath}" looks like an administrative API but lacks authentication middleware in its route definition chain.` +
            unknownNote,
          remediation: `Add your authentication middleware: router.${method.toLowerCase()}('${routePath}', requireAuth, requireRole('admin'), handler);`
        });
      }

      if (!isAdmin && !hasAuth && !clientSide && MUTATING_METHODS.has(method) && !isPublicByDesign(routePath) && !reportedMutation.has(routeKey)) {
        reportedMutation.add(routeKey);
        const fw = receivers.get(receiver) === 'fastify' ? 'Fastify' : 'Express';
        const signup = looksLikeRegistration(method, routePath);
        findings.push({
          ruleId: 'AUTH-002',
          // Middleware that is present but not recognised may well be auth: a hint, not a gate
          severity: isUnknown || signup ? 'MEDIUM' : 'HIGH',
          title: `State-Modifying Route Without Auth: ${method} ${routePath}`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          ...(isUnknown || signup ? { confidence: 'LOW' } : {}),
          description: `${fw} endpoint "${method} ${routePath}" changes state but no authentication middleware, guard or in-handler check was found.` +
            (signup ? REGISTRATION_NOTE : '') +
            unknownNote,
          remediation: `Add your authentication middleware: ${receiver}.${method.toLowerCase()}('${localPath}', requireAuth, handler). If the endpoint is public by design, suppress it with an authwarden-disable-line comment.`
        });
      }

      // A limiter applied where the router is mounted (app.use('/v1/auth', authLimiter)) covers the route
      const hasRateLimit = fileRateLimit || projectRateLimits.global ||
        projectRateLimits.prefixes.some(p => prefixCovers(p, routePath, { caseInsensitive: true }));
      if (isLoginOrAuth && !hasRateLimit && method === 'POST') {
        findings.push({
          ruleId: 'AUTH-006',
          severity: 'HIGH',
          title: `Unthrottled Authentication Endpoint: ${method} ${routePath}`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          description: `Authentication endpoint "${routePath}" does not apply rate limiting, leaving it vulnerable to automated brute-force and credential stuffing attacks.`,
          remediation: `Apply a rate limiter (e.g. express-rate-limit): router.post('${routePath}', authLimiter, handler);`
        });
      }
    }
  }

  // 4. FastAPI / Python Route Patterns
  if (file.ext === '.py') {
    const pyRouters = collectFastApiRouters(code, skeleton, extraAuth);
    const optionalSchemes = pyOptionalSchemes(code);
    const presenceOnly = pySchemeNames(code);
    const importedRouters = new Map(); // memo: receiver name -> imported router declaration
    const isFlask = /\bFlask\s*\(|\bfrom\s+flask\b|\bBlueprint\s*\(/.test(skeleton + code.slice(0, 2000));
    const pyRouteRegex = /@(\w+)\.(get|post|put|delete|patch|route)\s*\(/g;
    let pyMatch;
    while ((pyMatch = pyRouteRegex.exec(skeleton)) !== null) {
      const routerName = pyMatch[1];
      let routerInfo = pyRouters.get(routerName);
      if (!routerInfo) {
        // Declared in another module and imported here: from app.main import bp
        if (!importedRouters.has(routerName)) importedRouters.set(routerName, importedPyRouter(project, code, routerName, relPath));
        const imported = importedRouters.get(routerName);
        if (imported) routerInfo = { prefix: imported.prefix, guarded: Boolean(imported.guarded), exempts: imported.exempts || [], hook: imported.guarded ? 1 : undefined, hookFile: imported.hookFile, line: 0, flask: imported.flask };
      }
      if (!routerInfo && routerName !== 'app' && routerName !== 'router') continue;
      const flask = isFlask || Boolean(routerInfo?.flask);
      const importedDecl = importedRouters.get(routerName);
      const include = project?.pyIncludes?.get(`${relPath}#${routerName}`) ||
        (importedDecl ? project?.pyIncludes?.get(`${importedDecl.module}#${importedDecl.name}`) : null) || null;
      const [decOpen, decClose] = balancedRange(skeleton, pyMatch.index + pyMatch[0].length - 1);
      const pathMatch = code.slice(decOpen, decClose).match(/^\(\s*(?:path\s*=\s*)?['"]([^'"]*)['"]/);
      if (!pathMatch) continue;
      // @app.route('/x', methods=['POST', 'DELETE']) declares several methods; GET when none are listed
      const methods = pyMatch[2] === 'route'
        ? (() => {
          const listed = (code.slice(decOpen, decClose).match(/\bmethods\s*=\s*[[(]([^\])]*)[\])]/) || [])[1];
          const names = listed ? [...listed.matchAll(/['"](\w+)['"]/g)].map(x => x[1].toUpperCase()) : [];
          return names.length ? names : ['GET'];
        })()
        : [pyMatch[2].toUpperCase()];
      const method = methods[0];
      // Flask: url_prefix given at register_blueprint() replaces the one given to Blueprint()
      const declaredPrefix = flask && include?.ownPrefix != null ? '' : routerInfo?.prefix || '';
      const routePath = (((include?.prefix) || '') + declaredPrefix + pathMatch[1]) || '/';
      const lineNo = lineOf(code, pyMatch.index);

      // Only the decorator arguments and the function parameters can declare a dependency
      const defMatch = /\bdef\s+\w+\s*\(/g;
      defMatch.lastIndex = decClose;
      const def = defMatch.exec(skeleton);
      let paramsSkel = '';
      if (def && def.index - decClose < 600) {
        const [pOpen, pClose] = balancedRange(skeleton, def.index + def[0].length - 1);
        paramsSkel = skeleton.slice(pOpen, pClose + 1);
      }
      const decoratorSkel = skeleton.slice(decOpen, decClose + 1);
      const inSignature = pyHasAuth(decoratorSkel, optionalSchemes, presenceOnly) || pyHasAuth(paramsSkel, optionalSchemes, presenceOnly) ||
        Boolean(extraAuth && (extraAuth.test(decoratorSkel) || extraAuth.test(paramsSkel)));
      // Other decorators between the route decorator and the def: @login_required, @jwt_required()
      // @jwt_required(optional=True) lets anonymous callers through: drop such decorators first.
      // Decorators are split as units, so an argument list across several lines stays with its decorator.
      const stackStart = decClose + 1;
      const stackCode = def && def.index > decClose ? code.slice(stackStart, def.index) : '';
      const stackSkel = stackCode
        ? stackCode.split(/\n(?=\s*@)/).filter(unit => !/\boptional\s*=\s*True\b/.test(unit))
          .map(unit => skeleton.slice(stackStart + stackCode.indexOf(unit), stackStart + stackCode.indexOf(unit) + unit.length)).join('\n')
        : '';
      const inDecorators = PY_DECORATOR_AUTH.test(stackSkel) || Boolean(extraAuth && extraAuth.test(stackSkel));
      // a before_request hook that lets some paths through does not guard them
      const routerGuarded = Boolean(routerInfo?.guarded) && !(routerInfo.exempts || []).some(p => routePath.startsWith(p) || pathMatch[1].startsWith(p));
      const includeGuarded = Boolean(include?.guarded);
      // if not current_user.is_authenticated: return login_manager.unauthorized() — a check inside the view itself
      const inView = !inSignature && !inDecorators && def ? Boolean(pyHookGuard(pyFunctionBody(code, def.index), extraAuth)) : false;
      const hasAuth = inSignature || inDecorators || inView || routerGuarded || includeGuarded;
      const isAdmin = ADMIN_ROUTE_PATTERNS.some(p => p.test(routePath));
      for (const m of methods) {
        recordRoute({
          method: m, path: routePath, line: lineNo, framework: flask ? 'Flask' : 'FastAPI',
          auth: hasAuth ? 'protected' : 'unprotected',
          evidence: inSignature ? 'security dependency on route'
            : inDecorators ? 'auth decorator on route'
            : inView ? 'auth check in view'
            : routerGuarded ? (routerInfo.hookFile ? `before_request check on ${routerName} (${routerInfo.hookFile})` : routerInfo.hook ? `before_request check on ${routerName} (line ${routerInfo.hook})` : `router dependencies on ${routerName} (line ${routerInfo.line})`)
            : includeGuarded ? include.evidence
            : 'no security dependency found'
        });
      }

      if (isAdmin && !hasAuth) {
        findings.push({
          ruleId: 'AUTH-001',
          severity: 'CRITICAL',
          title: `${flask ? 'Flask' : 'FastAPI'} Admin Route Missing ${flask ? 'Auth Decorator' : 'Security Dependency'}: ${methods.join('/')} ${routePath}`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          description: flask
            ? `Flask endpoint "${routePath}" has no @login_required (or similar) decorator and no rejecting before_request hook on its blueprint.`
            : `FastAPI endpoint "${routePath}" is defined without a Depends(verify_admin_token) or Security dependency.`,
          remediation: flask
            ? `Add @login_required (Flask-Login) or @jwt_required() (Flask-JWT-Extended) below the route decorator.`
            : `Protect route: @router.${method.toLowerCase()}('${routePath}', dependencies=[Depends(require_admin)])`
        });
      } else if (!hasAuth && !isPublicByDesign(routePath)) {
        const mutating = methods.filter(m => MUTATING_METHODS.has(m));
        if (mutating.length) {
          const signup = mutating.length === 1 && looksLikeRegistration(mutating[0], routePath);
          findings.push({
            ruleId: 'AUTH-002',
            severity: signup ? 'MEDIUM' : 'HIGH',
            ...(signup ? { confidence: 'LOW' } : {}),
            title: `State-Modifying Route Without Auth: ${mutating.join('/')} ${routePath}`,
            file: relPath,
            line: lineNo,
            snippet: lines[lineNo - 1]?.trim(),
            description: (flask
              ? `Flask endpoint "${mutating.join('/')} ${routePath}" changes state but has no @login_required (or similar) decorator, in-view check or rejecting before_request hook.`
              : `FastAPI endpoint "${mutating.join('/')} ${routePath}" changes state but declares no security dependency on the route, its router or its include_router call.`) + (signup ? REGISTRATION_NOTE : ''),
            remediation: flask
              ? 'Add @login_required (Flask-Login) or @jwt_required() (Flask-JWT-Extended) below the route decorator.'
              : 'Add a security dependency: current_user = Depends(get_current_user), or dependencies=[Depends(...)] on the router.'
          });
        }
      }
    }

    // Flask class-based views: app.add_url_rule('/users/<int:id>', view_func=UserAPI.as_view('user'))
    const AUTH_DECORATOR_NAME = /login_required|jwt_required|auth_required|roles?_required|roles_accepted|permissions?_required|permissions_accepted|admin_required|requires_auth/;
    for (const r of code.matchAll(/\b(\w+)\.add_url_rule\s*\(/g)) {
      const [o, c] = balancedRange(skeleton, r.index + r[0].length - 1);
      const argsCode = code.slice(o + 1, c);
      const view = argsCode.match(/view_func\s*=\s*(\w+)\.as_view\s*\(/);
      const rule = argsCode.match(/^\s*(?:rule\s*=\s*)?['"]([^'"]+)['"]/);
      if (!view || !rule) continue;
      const cls = new RegExp(`^([ \\t]*)class\\s+${view[1]}\\s*\\(([^)]*)\\)\\s*:`, 'm').exec(code);
      if (!cls) continue;
      const clsBody = pyFunctionBody(code, cls.index + cls[1].length);
      const routerInfo = pyRouters.get(r[1]);
      const routePath = ((routerInfo?.prefix || '') + rule[1]) || '/';
      const classDecorators = (clsBody.match(/\bdecorators\s*=\s*\[([^\]]*)\]/) || [])[1] || '';
      const classAuth = AUTH_DECORATOR_NAME.test(classDecorators) && !/optional\s*=\s*True/.test(classDecorators);
      const listed = (argsCode.match(/\bmethods\s*=\s*[[(]([^\])]*)[\])]/) || [])[1];
      const lineNo = lineOf(code, r.index);
      for (const d of clsBody.matchAll(/((?:^[ \t]*@[^\n]*\n)*)^[ \t]*def\s+(get|post|put|patch|delete)\s*\(\s*self/gm)) {
        const method = d[2].toUpperCase();
        if (listed && !new RegExp(`['"]${method}['"]`, 'i').test(listed)) continue;
        const methodAuth = PY_DECORATOR_AUTH.test(d[1]) && !/optional\s*=\s*True/.test(d[1]);
        const hasAuth = classAuth || methodAuth || Boolean(routerInfo?.guarded);
        recordRoute({
          method, path: routePath, line: lineNo, framework: 'Flask',
          auth: hasAuth ? 'protected' : 'unprotected',
          evidence: classAuth ? `decorators on ${view[1]}` : methodAuth ? `auth decorator on ${view[1]}.${d[2]}` : routerInfo?.guarded ? `before_request check on ${r[1]}` : 'no auth decorator found'
        });
        if (!hasAuth && ADMIN_ROUTE_PATTERNS.some(p => p.test(routePath))) {
          findings.push({
            ruleId: 'AUTH-001',
            severity: 'CRITICAL',
            title: `Flask Admin Route Missing Auth Decorator: ${method} ${routePath}`,
            file: relPath,
            line: lineNo,
            snippet: lines[lineNo - 1]?.trim(),
            description: `Flask class-based view ${view[1]} serves "${routePath}" without login_required in its decorators.`,
            remediation: `Add decorators = [login_required] to ${view[1]}.`
          });
        } else if (!hasAuth && MUTATING_METHODS.has(method) && !isPublicByDesign(routePath)) {
          findings.push({
            ruleId: 'AUTH-002',
            severity: 'HIGH',
            title: `State-Modifying Route Without Auth: ${method} ${routePath}`,
            file: relPath,
            line: lineNo,
            snippet: lines[lineNo - 1]?.trim(),
            description: `Flask class-based view ${view[1]} handles "${method} ${routePath}" without login_required in its decorators.`,
            remediation: `Add decorators = [login_required] to ${view[1]}, or decorate its ${d[2]} method.`
          });
        }
      }
    }
  }

  // Class declarations with their attribute / annotation header and body range (C# and Java)
  const classInfos = [];
  if (file.ext === '.cs' || file.ext === '.java') {
    for (const m of skeleton.matchAll(/\bclass\s+(\w+)/g)) {
      // The body brace follows the declaration closely; do not scan the whole file for every 'class'
      const near = skeleton.slice(m.index, m.index + 2000).search(/[{;]/);
      const open = near !== -1 && skeleton[m.index + near] === '{' ? m.index + near : -1;
      const body = open === -1 ? [m.index, m.index] : balancedRange(skeleton, open, skeleton.length);
      classInfos.push({ name: m[1], index: m.index, headerStart: declStart(skeleton, m.index), body });
    }
  }
  // The innermost class whose body contains the index: a nested DTO does not take over later actions
  const classAt = (index) => {
    let found = null;
    for (const c of classInfos) if (c.body[0] < index && index < c.body[1] && (!found || c.body[0] > found.body[0])) found = c;
    return found;
  };

  // 5. C# / ASP.NET Core Controllers & Minimal APIs
  if (file.ext === '.cs') {
    const aspnet = aspnetGuardsFor(project, relPath);
    const isController = /class\s+\w+Controller\b|:\s*(?:ControllerBase|Controller)\b|\[ApiController\]/.test(skeleton);
    if (isController) {
      const globalControllerAuth = aspnet.fallback || aspnet.controllers || null;

      // The verb may share an attribute list with others ([HttpPost("x"), AllowAnonymous]); the
      // method may carry virtual/override/new/sealed, and its return type may be nullable,
      // an array or a nested generic (Task<ActionResult<UserDto?>>, ActionResult<string[]>).
      const actionRegex = /\[(?:[^\][\n]{0,200},\s*)?(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)(?:\((?:\s*"([^"]*)")?[^)\]]*\))?(?:\s*,[^\]]*)?\](?:\s*\[[^\]]+\])*\s*(?:public|protected)\s+(?:(?:async|virtual|override|new|sealed|static)\s+)*[\w.]+(?:\s*<[\w.<>,?\[\]\s]*>)?\??(?:\[\])*\??\s+([A-Za-z0-9_]+)\s*\(([^)]*)\)/g;
      let actMatch;
      while ((actMatch = actionRegex.exec(code)) !== null) {
        const httpAttr = actMatch[1];
        const subRoute = actMatch[2] || '';
        const actionName = actMatch[3];
        const methodParams = actMatch[4] || '';
        const methodLineNo = lineOf(code, actMatch.index);
        const method = httpAttr === 'Route' ? 'ANY' : httpAttr.replace(/^Http/, '').toUpperCase();

        // Attributes of the class this action belongs to (a file may hold several controllers)
        const owner = classAt(actMatch.index);
        const classHeaderSkel = owner ? skeleton.slice(owner.headerStart, owner.index) : '';
        const classHeaderCode = owner ? code.slice(owner.headerStart, owner.index) : '';
        const classRoute = (classHeaderCode.match(/\[Route\(\s*["']([^"']+)["']\s*\)\]/i) || [])[1] || '';
        const baseName = owner ? (skeleton.slice(owner.index, owner.index + 300).match(/^class\s+\w+(?:\s*<[^>{]*>)?\s*:\s*([\w.]+)/) || [])[1] : null;
        const inherited = baseName ? csInheritedAuth(project, baseName.split('.').pop(), relPath) : null;
        const ownAuthorize = CS_AUTHORIZE.test(classHeaderSkel);
        // [AllowAnonymous] at any level, inherited included, wins over [Authorize]
        const classAllowAnonymous = CS_ALLOW_ANONYMOUS.test(classHeaderSkel) || Boolean(inherited?.allowAnonymous);
        const classAttrAuthorize = ownAuthorize || Boolean(inherited?.authorize);
        const classHasAuthorize = classAttrAuthorize || (Boolean(globalControllerAuth) && !classAllowAnonymous);

        // ASP.NET Core route tokens: [controller] is the class name without "Controller", [action] the method name
        const controllerName = owner ? owner.name.replace(/Controller$/, '') : '';
        const fullRoute = ('/' + classRoute + '/' + subRoute)
          .replace(/\[controller\]/gi, controllerName).replace(/\[action\]/gi, actionName)
          .replace(/\/+/g, '/').replace(/\/$/, '');
        const methodAttributes = skeleton.slice(declStart(skeleton, actMatch.index), actMatch.index) + skeleton.slice(actMatch.index, actMatch.index + actMatch[0].length).split(/\b(?:public|protected)\b/)[0];
        const methodHasAuthorize = CS_AUTHORIZE.test(methodAttributes);
        const methodHasAllowAnonymous = CS_ALLOW_ANONYMOUS.test(methodAttributes);

        // [AllowAnonymous] at any level wins over [Authorize] in ASP.NET Core
        const isAuthorized = (classHasAuthorize || methodHasAuthorize) && !methodHasAllowAnonymous && !classAllowAnonymous;
        const isAdmin = ADMIN_ROUTE_PATTERNS.some(p => p.test(fullRoute)) || /admin/i.test(actionName);
        recordRoute({
          method, path: fullRoute || actionName, line: methodLineNo, framework: 'ASP.NET Core',
          auth: isAuthorized ? 'protected' : 'unprotected',
          evidence: methodHasAllowAnonymous ? '[AllowAnonymous]'
            : classAllowAnonymous ? '[AllowAnonymous] on controller'
            : methodHasAuthorize ? '[Authorize] on action'
            : ownAuthorize ? '[Authorize] on controller'
            : classAttrAuthorize ? `[Authorize] inherited from ${inherited.from}`
            : isAuthorized ? `global authorization policy (${globalControllerAuth})`
            : 'no [Authorize] attribute'
        });

        if (isAdmin && !isAuthorized) {
          findings.push({
            ruleId: 'AUTH-001',
            severity: 'CRITICAL',
            title: `ASP.NET Core Admin Endpoint Missing [Authorize]: ${method} ${fullRoute || actionName}`,
            file: relPath,
            line: methodLineNo,
            snippet: lines[methodLineNo - 1]?.trim(),
            description: `Action "${actionName}" at route "${fullRoute}" contains administrative keywords but lacks the [Authorize] attribute, allowing unauthenticated caller access.`,
            remediation: `Add [Authorize] or [Authorize(Roles = "Admin")] attribute to the action method or controller class.`
          });
        }

        const hasFileUpload = /\b(?:IFormFile|IFormFileCollection|IEnumerable<IFormFile>|List<IFormFile>)\b/i.test(methodParams) ||
          /\b(?:Request\.Form\.Files|InitiateMultipartUpload|UploadPart|CompleteMultipartUpload|GetPreSignedURL)/i.test(lines.slice(methodLineNo - 1, methodLineNo + 25).join('\n'));

        if (hasFileUpload && !isAuthorized) {
          findings.push({
            ruleId: 'AUTH-008',
            severity: 'HIGH',
            title: `Unauthenticated File Upload Endpoint: ${method} ${fullRoute || actionName}`,
            file: relPath,
            line: methodLineNo,
            snippet: lines[methodLineNo - 1]?.trim(),
            description: `Endpoint "${method} ${fullRoute || actionName}" accepts file uploads or initiates multipart upload without authentication ([Authorize]). Anonymous upload endpoints enable storage exhaustion, malware hosting, and denial of service.`,
            remediation: `Add [Authorize] attribute to the upload action method or require caller authentication before processing uploads.`
          });
        } else if (!isAuthorized && ['POST', 'PUT', 'DELETE'].includes(method)) {
          if (!/login|register|signup|forgot|webhook|callback|health|auth/i.test(fullRoute + actionName)) {
            findings.push({
              ruleId: 'AUTH-002',
              severity: 'HIGH',
              title: `State-Modifying ASP.NET Core Route Without [Authorize]: ${method} ${fullRoute || actionName}`,
              file: relPath,
              line: methodLineNo,
              snippet: lines[methodLineNo - 1]?.trim(),
              description: `State-altering endpoint "${method} ${fullRoute || actionName}" lacks [Authorize] attribute. Attackers can execute mutations anonymously.`,
              remediation: `Decorate the endpoint with [Authorize].`
            });
          }
        }

        if (/\[FromBody\]\s*(?:User|Account|Order|Payment|Role|Permission)\b|\b(?:User|Account|Order|Payment|Role|Permission)\s+[a-z]\w*(?:\s*,|\s*\))/i.test(methodParams) &&
            !/DTO|Request|Model|Input|Vm/i.test(methodParams)) {
          findings.push({
            ruleId: 'AUTH-005',
            severity: 'MEDIUM',
            title: `Mass Assignment Risk in ASP.NET Core Controller: ${actionName}()`,
            file: relPath,
            line: methodLineNo,
            snippet: lines[methodLineNo - 1]?.trim(),
            description: `Action binds request body directly to a core database entity type. Attackers can tamper with sensitive model properties (e.g. IsAdmin, Role, Balance).`,
            remediation: `Use dedicated Input/DTO classes instead of direct entity binding, or specify [Bind("AllowedProp1,AllowedProp2")].`
          });
        }
      }
    }

    // 5b. C# / ASP.NET Core Minimal APIs
    /**
     * Follows `var x = y.MapGroup("/p")...` declarations back from a use site:
     * the nearest declaration before the endpoint wins (so two methods that both
     * call their group `group` do not share auth), and a group inherits from
     * the group it was created on.
     */
    // Assignment positions per variable name, found once per file; results memoised per declaration
    const assignments = new Map();
    for (const d of skeleton.matchAll(/\b([A-Za-z_]\w*)\s*=(?![=>])/g)) {
      if (!assignments.has(d[1])) assignments.set(d[1], []);
      assignments.get(d[1]).push(d.index + d[0].indexOf(d[1]));
    }
    const groupMemo = new Map();
    let extensionList = null;
    const extensionMethods = () => extensionList || (extensionList = [...skeleton.matchAll(/\bstatic\s+[\w<>\[\],.?]{1,120}(?:\s+[\w<>\[\],.?]{1,120}){0,3}?\s+(\w+)\s*\(\s*this\s+[\w<>.?]+\s+(\w+)/g)].map(m => {
      const near = skeleton.slice(m.index, m.index + 600).search(/\{/);
      const open = near === -1 ? -1 : m.index + near;
      const body = open === -1 ? [m.index, m.index] : balancedRange(skeleton, open, skeleton.length);
      // RequireAuthorization() at the call site applies to what the method returns
      const returned = (skeleton.slice(body[0], body[1]).match(/\breturn\s+(\w+)\s*;/) || [])[1] || null;
      return { name: m[1], thisParam: m[2], returned, body };
    }));
    const groupAuthorization = (name, before, depth = 0) => {
      const none = { authorized: false, prefix: '', via: name };
      if (depth > 6) return none;
      const positions = assignments.get(name) || [];
      let lo = 0;
      let hi = positions.length - 1;
      let at = -1;
      while (lo <= hi) { const mid = (lo + hi) >> 1; if (positions[mid] < before) { at = mid; lo = mid + 1; } else hi = mid - 1; }
      if (at === -1) return none;
      const decl = { index: positions[at] };
      const memoKey = `${name}@${decl.index}`;
      if (groupMemo.has(memoKey)) return groupMemo.get(memoKey);
      const result = resolveGroup(name, decl, depth);
      groupMemo.set(memoKey, result);
      return result;
    };
    const resolveGroup = (name, decl, depth) => {
      const none = { authorized: false, prefix: '', via: name };
      const end = skeleton.indexOf(';', decl.index);
      const stmtSkel = skeleton.slice(decl.index, end === -1 ? skeleton.length : end);
      const stmtCode = code.slice(decl.index, end === -1 ? skeleton.length : end);
      const parentName = (stmtSkel.match(/=\s*(\w+)\s*\.\s*MapGroup\s*\(/) || [])[1];
      const prefix = (stmtCode.match(/MapGroup\s*\(\s*"([^"]*)"/) || [])[1] || '';
      const own = /\.\s*RequireAuthorization\s*\(/.test(stmtSkel);
      const anon = /\.\s*AllowAnonymous\s*\(/.test(stmtSkel);
      const parent = parentName && parentName !== name ? groupAuthorization(parentName, decl.index, depth + 1) : none;
      return {
        authorized: !anon && (own || parent.authorized),
        prefix: (parentName ? parent.prefix : '') + prefix,
        via: own ? name : parent.authorized ? parent.via : name
      };
    };
    const minimalApiRegex = /\b([a-zA-Z0-9_]+)\.(MapGet|MapPost|MapPut|MapDelete|MapPatch)\s*\(\s*["']([^"']+)["']/g;
    let minMatch;
    while ((minMatch = minimalApiRegex.exec(code)) !== null) {
      if (!/\w/.test(skeleton[minMatch.index])) continue; // inside a string literal
      const caller = minMatch[1];
      const httpVerb = minMatch[2].replace(/^Map/, '').toUpperCase();
      const routePath = minMatch[3];
      const lineNo = lineOf(code, minMatch.index);

      // The endpoint's own arguments, then every chained call (.RequireAuthorization(), .AllowAnonymous(), ...)
      const [argsOpen, argsClose] = balancedRange(skeleton, minMatch.index + minMatch[0].indexOf('('));
      let pos = argsClose + 1;
      for (;;) {
        const rest = skeleton.slice(pos).match(/^\s*\.\s*\w+\s*(?:<[^>()]*>)?\s*\(/);
        if (!rest) break;
        const [, callClose] = balancedRange(skeleton, pos + rest[0].length - 1);
        pos = callClose + 1;
      }
      const argsSkel = skeleton.slice(argsOpen, argsClose + 1);
      const chainSkel = skeleton.slice(argsClose + 1, pos);

      const hasAuth = /\.\s*RequireAuthorization\s*\(/.test(chainSkel) || CS_AUTHORIZE.test(argsSkel);
      const hasAllowAnonymous = /\.\s*AllowAnonymous\s*\(/.test(chainSkel) || CS_ALLOW_ANONYMOUS.test(argsSkel);
      const group = groupAuthorization(caller, minMatch.index);
      const isGroupAuthorized = group.authorized;

      // Endpoints mapped inside an extension method that callers chain with .RequireAuthorization()
      let extensionGuard = null;
      if (aspnet.authorizedExtensions.size > 0) {
        // Only the extension method whose body actually contains this endpoint
        const enclosing = extensionMethods().find(x => x.body[0] < minMatch.index && minMatch.index < x.body[1]);
        // routes.MapPost(...) on the outer builder is not part of the group the method returns
        const outsideReturned = enclosing && caller === enclosing.thisParam && enclosing.returned && enclosing.returned !== enclosing.thisParam;
        if (enclosing && !outsideReturned && aspnet.authorizedExtensions.has(enclosing.name)) extensionGuard = enclosing.name;
      }

      const fallbackAuth = aspnet.fallback || null;
      const isAuthorized = (hasAuth || isGroupAuthorized || Boolean(extensionGuard) || Boolean(fallbackAuth)) && !hasAllowAnonymous;
      const isAdmin = ADMIN_ROUTE_PATTERNS.some(p => p.test(routePath)) || /admin/i.test(routePath);
      recordRoute({
        method: httpVerb, path: group.prefix ? ('/' + group.prefix + '/' + routePath).replace(/\/+/g, '/').replace(/(.)\/$/, '$1') : routePath, line: lineNo, framework: 'ASP.NET Core Minimal API',
        auth: isAuthorized ? 'protected' : 'unprotected',
        evidence: hasAllowAnonymous ? '.AllowAnonymous()'
          : hasAuth ? '.RequireAuthorization() on endpoint'
          : isGroupAuthorized ? `.RequireAuthorization() on group ${group.via}`
          : extensionGuard ? `${extensionGuard}().RequireAuthorization() where the endpoints are mapped`
          : fallbackAuth ? `fallback authorization policy (${fallbackAuth})`
          : 'no .RequireAuthorization()'
      });
      const hasFileUpload = /\b(?:IFormFile|IFormFileCollection|IEnumerable<IFormFile>|List<IFormFile>)\b/i.test(argsSkel) ||
        /\b(?:Request\.Form\.Files|InitiateMultipartUpload|UploadPart|CompleteMultipartUpload|GetPreSignedURL)/i.test(argsSkel);

      if (isAdmin && !isAuthorized) {
        findings.push({
          ruleId: 'AUTH-001',
          severity: 'CRITICAL',
          title: `ASP.NET Core Minimal API Admin Route Missing RequireAuthorization: ${httpVerb} ${routePath}`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          description: `Minimal API endpoint "${httpVerb} ${routePath}" contains administrative keywords but lacks .RequireAuthorization(), allowing unauthenticated access.`,
          remediation: `Chain .RequireAuthorization() to the endpoint mapping: app.${minMatch[2]}('${routePath}', ...).RequireAuthorization();`
        });
      } else if (hasFileUpload && !isAuthorized) {
        findings.push({
          ruleId: 'AUTH-008',
          severity: 'HIGH',
          title: `Unauthenticated File Upload Minimal API: ${httpVerb} ${routePath}`,
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          description: `Minimal API endpoint "${httpVerb} ${routePath}" accepts file uploads without requiring authentication.`,
          remediation: `Chain .RequireAuthorization() to the upload endpoint.`
        });
      } else if (!isAuthorized && ['POST', 'PUT', 'DELETE'].includes(httpVerb)) {
        if (!/login|register|signup|forgot|webhook|callback|health|auth/i.test(routePath)) {
          findings.push({
            ruleId: 'AUTH-002',
            severity: 'HIGH',
            title: `State-Modifying ASP.NET Core Minimal API Without Authorization: ${httpVerb} ${routePath}`,
            file: relPath,
            line: lineNo,
            snippet: lines[lineNo - 1]?.trim(),
            description: `State-altering Minimal API "${httpVerb} ${routePath}" lacks .RequireAuthorization(). Anonymous users can invoke mutations.`,
            remediation: `Chain .RequireAuthorization() to the endpoint.`
          });
        }
      }
    }

    // 5c. Check for Unconditional Swagger UI in Production (SPEC-005)
    const swaggerMatch = skeleton.match(/\b(?:app|builder)\.UseSwaggerUI\s*\(/);
    if (swaggerMatch) {
      const prevCode = code.slice(Math.max(0, swaggerMatch.index - 350), swaggerMatch.index);
      const hasDevCheck = /IsDevelopment\s*\(\s*\)/i.test(prevCode) || /IsEnvironment\s*\(\s*["']Development["']\s*\)/i.test(prevCode);
      if (!hasDevCheck) {
        const lineNo = lineOf(code, swaggerMatch.index);
        findings.push({
          ruleId: 'SPEC-005',
          severity: 'MEDIUM',
          title: 'Unconditional Swagger UI Registration in Production',
          file: relPath,
          line: lineNo,
          snippet: lines[lineNo - 1]?.trim(),
          description: 'Swagger UI is registered without verifying whether the application is running in Development mode. In production, this publicly exposes internal API routes, data structures, and schemas to unauthenticated attackers.',
          remediation: 'Wrap Swagger in an environment check: if (app.Environment.IsDevelopment()) { app.UseSwagger(); app.UseSwaggerUI(); }'
        });
      }
    }
  }

  // 6. Java Spring Boot Controllers
  if (file.ext === '.java' && /@RestController\b|@Controller\b/.test(skeleton)) {
    /**
     * Method-security annotations in [from, to): 'restrict', 'permit' or null.
     * @PreAuthorize("permitAll()"), @Secured("ROLE_ANONYMOUS") and similar admit anonymous callers.
     */
    const securityAnnotation = (from, to) => {
      let result = null;
      const ms = project?.methodSecurity;
      // Without the matching @Enable...MethodSecurity switch, Spring ignores the annotation at runtime
      const enabled = (kind) => !ms ? true : kind === 'PreAuthorize' || kind === 'PostAuthorize' ? ms.prePost : kind === 'Secured' ? ms.secured : ms.jsr250;
      for (const a of skeleton.slice(from, to).matchAll(/@(PreAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\b/g)) {
        if (!enabled(a[1])) { result = result || 'inactive'; continue; }
        if (a[1] === 'PermitAll') { result = 'permit'; continue; }
        if (a[1] === 'DenyAll') return 'restrict';
        const at = from + a.index + a[0].length;
        const open = skeleton.slice(at, at + 20).match(/^\s*\(/);
        const args = open ? code.slice(at + open[0].length, balancedRange(skeleton, at + open[0].length - 1)[1]) : '';
        const values = [...args.matchAll(/"([^"]*)"/g)].map(v => v[1]);
        const permits = values.some(v => /^\s*(?:permitAll|isAnonymous)\b|^\s*true\s*$|IS_AUTHENTICATED_ANONYMOUSLY|^ROLE_ANONYMOUS$/i.test(v));
        if (permits) { result = 'permit'; continue; }
        return 'restrict';
      }
      return result;
    };
    /** Path strings of a mapping annotation's arguments; a constant is resolved project-wide. */
    const mappingPaths = (args) => {
      const named = args.match(/\b(?:value|path)\s*=\s*(\{[^}]*\}|"[^"]*"|[\w.]+)/);
      const source = named ? named[1] : (args.trim().startsWith('{') ? args.slice(0, args.indexOf('}') + 1) : args.split(',')[0]);
      const literals = [...source.matchAll(/"([^"]*)"/g)].map(m => m[1]);
      if (literals.length) return { paths: literals, unresolved: false };
      const id = source.trim().match(/^([A-Za-z_][\w.]*)$/);
      if (id) {
        const value = project?.javaConstants?.get(id[1]) ?? project?.javaConstants?.get(id[1].split('.').pop());
        return value !== undefined ? { paths: [value], unresolved: false } : { paths: [''], unresolved: true };
      }
      return { paths: [''], unresolved: false };
    };
    const mappingRegex = /@(Get|Post|Put|Delete|Patch|Request)Mapping\b/g;
    let jMatch;
    while ((jMatch = mappingRegex.exec(skeleton)) !== null) {
      // Annotation arguments, then any further annotations, then the declaration
      let pos = jMatch.index + jMatch[0].length;
      let argsCode = '';
      const argOpen = skeleton.slice(pos).match(/^\s*\(/);
      if (argOpen) {
        const [o, c] = balancedRange(skeleton, pos + argOpen[0].length - 1);
        argsCode = code.slice(o + 1, c);
        pos = c + 1;
      }
      const annotationsStart = pos;
      for (;;) {
        const more = skeleton.slice(pos).match(/^\s*@\w+(?:\.\w+)*/);
        if (!more) break;
        pos += more[0].length;
        const paren = skeleton.slice(pos).match(/^\s*\(/);
        if (paren) pos = balancedRange(skeleton, pos + paren[0].length - 1)[1] + 1;
      }
      const decl = skeleton.slice(pos, pos + 400);
      if (/^\s*(?:(?:public|protected|private|abstract|final|static|sealed)\s+)*(?:class|interface|enum|record)\b/.test(decl)) continue; // class-level mapping
      const nameMatch = decl.match(/^[^({;=]*?\b(\w+)\s*\(/);
      if (!nameMatch) continue;
      const methodName = nameMatch[1];
      const methodLineNo = lineOf(code, jMatch.index);
      // @RequestMapping(value = "/x", method = RequestMethod.DELETE) declares its method in the arguments
      const declared = jMatch[1] === 'Request' ? [...argsCode.matchAll(/RequestMethod\.(GET|POST|PUT|DELETE|PATCH)\b/g)].map(x => x[1]) : [];
      const method = jMatch[1] !== 'Request' ? jMatch[1].toUpperCase() : declared.length === 1 ? declared[0] : 'ANY';
      const sub = mappingPaths(argsCode);

      const owner = classAt(jMatch.index);
      const classHeaderCode = owner ? code.slice(owner.headerStart, owner.index) : '';
      const classMapping = (() => {
        const at = classHeaderCode.search(/@RequestMapping\s*\(/);
        if (at === -1) return { paths: [''], unresolved: false };
        const open = owner.headerStart + at + classHeaderCode.slice(at).indexOf('(');
        return mappingPaths(code.slice(open + 1, balancedRange(skeleton, open)[1]));
      })();
      const classRoute = classMapping.paths[0];
      const pathUnresolved = classMapping.unresolved || sub.unresolved;
      const classAnnotation = owner ? securityAnnotation(owner.headerStart, owner.index) : null;
      // A method-level annotation replaces the class-level one
      const methodAnnotation = securityAnnotation(declStart(skeleton, jMatch.index), jMatch.index) || securityAnnotation(annotationsStart, pos);
      const effective = methodAnnotation || classAnnotation;
      const methodHasAuth = methodAnnotation === 'restrict';
      const classHasAuth = !methodAnnotation && classAnnotation === 'restrict';

      for (const subRoute of sub.paths) {
        const fullRoute = ('/' + classRoute + '/' + subRoute).replace(/\/+/g, '/').replace(/\/$/, '');
        const spring = effective === 'restrict' ? null
          : pathUnresolved ? { state: project?.springChains?.size ? 'unknown' : null, evidence: 'mapping path uses a constant that could not be resolved' }
          : springGuardFor(project, fullRoute, relPath, method)
            || (effective === 'inactive' ? { state: 'unknown', evidence: 'security annotation present, but method security is not enabled (@EnableMethodSecurity) for it' } : null);
        const springGlobal = spring?.state === 'protected' ? spring.evidence : null;
        const springUnknown = spring?.state === 'unknown' ? spring.evidence : null;
        const isAuthorized = effective === 'restrict' || Boolean(springGlobal);
        const isAdmin = ADMIN_ROUTE_PATTERNS.some(p => p.test(fullRoute)) || /admin/i.test(methodName);
        recordRoute({
          method, path: fullRoute || methodName, line: methodLineNo, framework: 'Spring',
          auth: isAuthorized ? 'protected' : springUnknown ? 'unknown' : 'unprotected',
          evidence: methodHasAuth ? 'security annotation on method'
            : classHasAuth ? 'security annotation on class'
            : springGlobal ? springGlobal
            : springUnknown ? springUnknown
            : 'no security annotation'
        });

        if (isAdmin && !isAuthorized) {
          findings.push({
            ruleId: 'AUTH-001',
            severity: 'CRITICAL',
            title: `Spring Boot Admin Endpoint Missing Security Annotation: ${method} ${fullRoute || methodName}`,
            file: relPath,
            line: methodLineNo,
            snippet: lines[methodLineNo - 1]?.trim(),
            ...(springUnknown ? { confidence: 'LOW' } : {}),
            description: `Spring Boot endpoint "${methodName}" at route "${fullRoute}" contains administrative keywords but lacks @PreAuthorize or @Secured annotation.`,
            remediation: `Add @PreAuthorize("hasRole('ADMIN')") to the method or class.`
          });
        }
      }
    }
  }

  // 7. Insecure CORS Configuration: Wildcard / Dynamic Origin with Credentials (AUTH-009)
  if (file.ext === '.cs') {
    const csharpCorsRegex = /(?:AllowAnyOrigin\s*\([^)]*\)[\s\S]{0,150}\.AllowCredentials\s*\(|\.SetIsOriginAllowed\s*\(\s*[^)]*=>\s*true\s*\)[\s\S]{0,150}\.AllowCredentials\s*\(|\.AllowCredentials\s*\(\)[\s\S]{0,150}\.SetIsOriginAllowed\s*\(\s*[^)]*=>\s*true\s*\))/i;
    const corsMatch = code.match(csharpCorsRegex);
    if (corsMatch) {
      const lineNo = lineOf(code, corsMatch.index);
      findings.push({
        ruleId: 'AUTH-009',
        severity: 'HIGH',
        title: 'Insecure CORS Policy: Arbitrary Origin with Credentials Allowed',
        file: relPath,
        line: lineNo,
        snippet: lines[lineNo - 1]?.trim(),
        description: 'CORS policy enables .AllowCredentials() together with .AllowAnyOrigin() or .SetIsOriginAllowed(_ => true). Attackers can host malicious sites that make authenticated cross-origin requests to your API.',
        remediation: 'Specify explicit trusted origins via .WithOrigins("https://yourdomain.com") when using .AllowCredentials().'
      });
    }
  } else if (['.js', '.ts'].includes(file.ext)) {
    const nodeCorsRegex = /cors\s*\(\s*\{[\s\S]{0,100}(?:origin\s*:\s*(?:true|['"]\*['"])[\s\S]{0,100}credentials\s*:\s*true|credentials\s*:\s*true[\s\S]{0,100}origin\s*:\s*(?:true|['"]\*['"]))/i;
    const match = code.match(nodeCorsRegex);
    if (match) {
      const lineNo = lineOf(code, match.index);
      findings.push({
        ruleId: 'AUTH-009',
        severity: 'HIGH',
        title: 'Insecure CORS Policy: Wildcard / Dynamic Origin with Credentials Allowed',
        file: relPath,
        line: lineNo,
        snippet: lines[lineNo - 1]?.trim(),
        description: 'Express CORS middleware allows credentials with origin: true or origin: "*". Any third-party website visited by an authenticated user can access private API responses.',
        remediation: 'Set origin to an explicit domain allowlist array: cors({ origin: ["https://app.example.com"], credentials: true }).'
      });
    }
  }

  // 8. BOLA / IDOR Pattern & Sensitive Data Exposure
  const codeLines = getCodeLines(file);
  const valueLines = codeLinesWithoutTypes(file); // the same lines, types blanked

  // Ownership evidence has to come from the function that runs the query. A fixed window of
  // nearby lines let a req.user in a neighbouring route hide an unscoped lookup.
  const lineStarts = [0];
  for (let k = 0; k < code.length; k++) if (code.charCodeAt(k) === 10) lineStarts.push(k + 1);
  let blocks = null;
  let blockParent = null;
  const fnMemo = new Map(); // line -> enclosing function lines
  const callerMemo = new Map(); // helper start line -> checked call lines, or null
  const blockKind = new Map(); // brace offset -> 0 not a function, 1 function, 2 inner callback
  const CONTROL_BEFORE_PAREN = /\b(?:if|for|foreach|while|switch|catch|with|using|lock|synchronized)\s*$/;
  /** True when the brace at `open` starts a function or method body, not an if/for/else/class block. */
  const opensFunctionBody = (open) => {
    let j = open - 1;
    while (j >= 0 && /\s/.test(skeleton[j])) j--;
    if ((skeleton[j] === '>' && (skeleton[j - 1] === '=' || skeleton[j - 1] === '-'))) return true; // => {  -> {
    // Allow a short return-type or throws clause between ")" and "{": ): Promise<T> {  ) throws IOException {
    const tail = skeleton.slice(Math.max(0, j - 160), j + 1);
    const close = tail.search(/\)\s*(?::[^;{}()]*|\s+throws\s+[\w.,\s]+)?$/);
    if (close === -1) return false;
    let k = Math.max(0, j - 160) + close;
    let depth = 0;
    for (; k >= 0; k--) {
      if (skeleton[k] === ')') depth++;
      else if (skeleton[k] === '(' && --depth === 0) break;
    }
    return k >= 0 && !CONTROL_BEFORE_PAREN.test(skeleton.slice(Math.max(0, k - 20), k));
  };
  /** Offset of the "(" matching the ")" at `close` in the skeleton, or -1. */
  const openParenOf = (close) => {
    let depth = 0;
    for (let k = close; k >= 0; k--) {
      if (skeleton[k] === ')') depth++;
      else if (skeleton[k] === '(' && --depth === 0) return k;
    }
    return -1;
  };
  /**
   * Head of the function whose body opens at `open`: whether it is an arrow, the offset where
   * its parameters start, and the text just before them. Null when the head cannot be read (a
   * return type holding braces, for example); every use of it then fails safe.
   */
  const functionHead = (open) => {
    let j = open - 1;
    while (j >= 0 && /\s/.test(skeleton[j])) j--;
    const arrow = skeleton[j] === '>' && (skeleton[j - 1] === '=' || skeleton[j - 1] === '-');
    if (arrow) {
      j -= 2;
      while (j >= 0 && /\s/.test(skeleton[j])) j--;
    }
    const base = Math.max(0, j - 160);
    const tail = skeleton.slice(base, j + 1);
    // ) {   ): Promise<T> {   ) throws IOException {   (req: Request): void =>
    const close = tail.search(arrow ? /\)\s*(?::[^;{}()=]*)?$/ : /\)\s*(?::[^;{}()]*|\s+throws\s+[\w.,\s]+)?$/);
    let start;
    if (close !== -1) {
      start = openParenOf(base + close);
      if (start < 0) return null;
    } else {
      const m = arrow && tail.match(/[A-Za-z_$][\w$]*$/); // t => {
      if (!m) return null;
      start = j + 1 - m[0].length;
    }
    return { arrow, start, before: skeleton.slice(Math.max(0, start - 120), start) };
  };
  // Calls that run their callback inside the caller: a lookup in the callback belongs to the
  // handler around it. Only the first argument counts: transaction(async (t) => {, .then(function (row) {.
  const INNER_WRAPPER = /\b(?:\$?transaction|withTransaction|runInTransaction|then|catch|finally|map|flatMap|forEach|filter|reduce|some|every|find|findIndex|Promise\s*\.\s*(?:all|allSettled|race|any))\s*\(\s*(?:async\s*)?(?:function\s*\*?\s*)?$/;
  /** True when the body at `open` is an unnamed callback passed straight to one of INNER_WRAPPER. */
  const isInnerCallback = (open) => {
    const head = functionHead(open);
    return !!head && (head.arrow || /\bfunction\s*\*?\s*$/.test(head.before)) && INNER_WRAPPER.test(head.before);
  };
  const indentOf = (s) => (s.match(/^[ \t]*/) || [''])[0].length;
  /** [first, last] line of the function enclosing line i, or null when it cannot be told (top-level code). */
  const enclosingFunctionLines = (i) => {
    if (!fnMemo.has(i)) fnMemo.set(i, findEnclosingFunction(i));
    return fnMemo.get(i);
  };
  const findEnclosingFunction = (i) => {
    if (file.ext === '.py') {
      const ind = indentOf(lines[i] || '');
      let start = -1;
      let defIndent = 0;
      for (let k = i - 1; k >= 0; k--) {
        const m = (codeLines[k] || '').match(/^([ \t]*)(?:async\s+)?def\s/);
        if (m && m[1].length < ind) { start = k; defIndent = m[1].length; break; }
      }
      if (start === -1) return null;
      let end = i;
      for (let k = i + 1; k < codeLines.length; k++) {
        const l = codeLines[k] || '';
        if (l.trim() && indentOf(l) <= defIndent) break;
        end = k;
      }
      return [start, end];
    }
    if (!skeleton.includes('{')) return null;
    if (!blocks) {
      // Blocks by opening offset, each with its parent: one pass, then O(log n + depth) per lookup.
      blocks = braceBlocks(skeleton).sort((a, b) => a[0] - b[0]);
      blockParent = new Int32Array(blocks.length);
      const open = [];
      blocks.forEach(([o], idx) => {
        while (open.length && blocks[open[open.length - 1]][1] < o) open.pop();
        blockParent[idx] = open.length ? open[open.length - 1] : -1;
        open.push(idx);
      });
    }
    const off = lineStarts[i] ?? 0;
    let lo = 0;
    let hi = blocks.length - 1;
    let idx = -1;
    while (lo <= hi) { // last block opening before off
      const mid = (lo + hi) >> 1;
      if (blocks[mid][0] < off) { idx = mid; lo = mid + 1; } else hi = mid - 1;
    }
    while (idx >= 0 && blocks[idx][1] <= off) idx = blockParent[idx];
    let found = null;
    for (; idx >= 0; idx = blockParent[idx]) { // innermost first
      const [o, c] = blocks[idx];
      let kind = blockKind.get(o);
      if (kind === undefined) {
        kind = !opensFunctionBody(o) ? 0 : isInnerCallback(o) ? 2 : 1;
        blockKind.set(o, kind);
      }
      if (!kind) continue;
      found = [lineAt(code, o) - 1, lineAt(code, c) - 1];
      if (kind === 1) break; // stop at the handler or a named function; walk out of inner callbacks
    }
    return found;
  };
  /**
   * Lines read for ownership evidence: the usual window around the query, cut to the function
   * that runs it. A long handler does not widen the window, and a neighbour route is left out.
   */
  const ownerRange = (i) => {
    let from = Math.max(0, i - 10);
    let to = Math.min(codeLines.length, i + 15);
    const fn = enclosingFunctionLines(i);
    if (fn) {
      from = Math.max(from, fn[0]);
      to = Math.min(to, fn[1] + 1);
    }
    return [from, to];
  };
  // `tenantId: req.headers['x-tenant']`, `userId: req.query.userId`, `Invoice.tenant_id == request.headers[...]`
  const SCOPE_FROM_REQUEST = /\b(?:user_?id|tenant_?id|owner_?id|org_?id|account_?id)\b\s*(?::|={2,3})\s*(?:(?:req|request|ctx(?:\s*\.\s*request)?|c\s*\.\s*req)\s*\.\s*(?:params|query|body|headers|cookies|args|form|json|GET|POST|get|header)\b|\(?\s*(?:await\s+)?headers\s*\(\s*\)\s*\)?)(?:\s*\.\s*\w+|\s*\[[^\]\n]*\]|\s*\([^)\n]*\))*/gi;
  // Body keys the server fills in from the caller's identity before the handler runs
  // (Juice Shop's appendUserId: req.body.UserId = tokenMap[jwtFrom(req)].data.id): `UserId: req.body.UserId`
  // is then the caller's own id, not a value they chose.
  const serverSetBodyKeys = () => {
    if (!project?.filesByRel) return new Set();
    if (serverSetBodyKeysMemo.has(project)) return serverSetBodyKeysMemo.get(project);
    const keys = new Set();
    for (const [, other] of project.filesByRel) {
      if (!JS_ROUTE_EXTS.has(other.ext)) continue;
      const otherCode = getCode(other);
      if (!otherCode || !otherCode.includes('.body.')) continue;
      for (const m of otherCode.matchAll(/\b(?:req|request)\s*\.\s*body\s*\.\s*(\w+)\s*=(?!=)([^;\n]*)/g)) {
        if (/token|jwt|user|auth|session|claims|identity/i.test(m[2]) && !new RegExp(`\\bbody\\s*\\.\\s*${m[1]}\\b`).test(m[2])) keys.add(m[1]);
      }
    }
    serverSetBodyKeysMemo.set(project, keys);
    return keys;
  };
  const scopeFromRequest = (text) => {
    const set = serverSetBodyKeys();
    return text.replace(SCOPE_FROM_REQUEST, (m) => {
      const key = (m.match(/\bbody\s*\.\s*(\w+)\s*$/) || [])[1];
      return key && set.has(key) ? m : ' ';
    });
  };
  const OWNER_EVIDENCE = /user_id|userId|tenant_id|tenantId|owner_id|ownerId|org_id|accountId|req\.user|current_user|User\.FindFirst|ClaimsPrincipal|User\.Identity/i;
  // Text that mentions an owner word without checking ownership: the client-supplied key itself
  // (req.params.userId), a route path ('/users/:userId', "/users/{user_id}"), a log line, or a
  // dependency that only authenticates (Depends(get_current_user)). Removed before the test.
  const NOT_OWNER_EVIDENCE = [
    /^.*\b(?:console|log|logger|logging)\s*\.\s*\w+\s*\(.*$/gm,
    // An owner key whose value the caller chooses (tenantId: req.headers['x-tenant']) scopes nothing.
    scopeFromRequest,
    /\b(?:req|request|ctx|c\.req)\s*\.\s*(?:params|query|body)\s*(?:\.\s*\w+|\[[^\]\n]*\])/g,
    /\bparams\s*\.\s*\w+/g,
    /\/(?::\w+|\{\w+\}|<(?:\w+:)?\w+>)/g,
    /\bDepends\s*\(\s*[\w.]+\s*\)/g
  ];
  /** Blanks the arguments of res.render(...): values handed to a template (userId: req.user.id) check nothing. */
  const withoutRenderArgs = (text) => {
    let out = text;
    for (const m of text.matchAll(/\bres(?:ponse)?\s*\.\s*render\s*\(/g)) {
      let depth = 0;
      let end = -1;
      for (let k = m.index + m[0].length - 1; k < text.length && k < m.index + 2000; k++) {
        if (text[k] === '(') depth++;
        else if (text[k] === ')' && --depth === 0) { end = k; break; }
      }
      if (end === -1) end = Math.min(text.length, m.index + 2000);
      out = out.slice(0, m.index) + out.slice(m.index, end).replace(/[^\n]/g, ' ') + out.slice(end);
    }
    return out;
  };
  const withoutNonEvidence = (text) => NOT_OWNER_EVIDENCE.reduce((t, re) => typeof re === 'function' ? re(t) : t.replace(re, ' '), withoutRenderArgs(text));
  const hasOwnerEvidence = (text) => OWNER_EVIDENCE.test(withoutNonEvidence(text));
  // A response that may carry the object: what follows `return`, or the arguments of res.json(...).
  const RESPONSE_TAIL = [
    /\breturn\b(.*)$/,
    /\b(?:res|reply|response|resp)\s*\.\s*(?:status\s*\([^)]*\)\s*\.\s*)?(?:json|jsonp|send|end|write)\s*\((.*)$/,
    /\bctx\s*\.\s*body\s*=(.*)$/
  ];
  const parenDepth = (t) => (t.match(/\(/g) || []).length - (t.match(/\)/g) || []).length;
  /**
   * Ownership evidence for the object looked up on line i. Evidence before the lookup or inside its
   * statement counts as before. Evidence after it counts only when the handler has not already
   * sent the object back: `if (req.query.format === 'pdf') return res.json({ pdf: order.pdfUrl })`
   * above `if (order.userId !== req.user.id)` leaks the order to anyone. Responses that do not
   * name the object (`if (!order) return res.sendStatus(404)`) do not count, nor do responses
   * gated on the object's own state (`if (post.isPublic) return res.json(post)`).
   * Returns { ok, leak, check } with 1-based lines of the early response and the late check.
   */
  /** Owner-named arguments of the Server Action whose body holds line i, or null. */
  const actionArgsAt = (i) => actionOwnerParams.find(a => i >= a.from && i <= a.to) || null;
  const esc = (n) => n.replace(/\$/g, '\\$');
  const serverSetKey = (rhs) => {
    const m = rhs.match(/\bbody\s*\.\s*(\w+)/);
    return Boolean(m) && serverSetBodyKeys().has(m[1]);
  };
  const callerChosenMemo = new Map();
  /**
   * Values in the function around line i that the caller chooses: owner-named Server Action
   * arguments, and variables assigned from an argument or from request input
   * (const userId = formData.get('userId'), const { userId } = Object.fromEntries(formData),
   * const ownerId = req.headers['x-user-id']). Returns { owner, all, params, sig, from, source }:
   * owner-named names, every name so assigned, the action's parameter names, the signature lines,
   * and where each owner name comes from ('action' or 'request').
   */
  const callerChosenAt = (i) => {
    const action = actionArgsAt(i);
    const fn = enclosingFunctionLines(i);
    const lo = action ? action.from : fn ? fn[0] : Math.max(0, i - 10);
    const hi = action ? action.to : fn ? fn[1] : i;
    const key = `${lo}:${hi}`;
    if (callerChosenMemo.has(key)) return callerChosenMemo.get(key);
    const source = new Map((action?.names || []).map(n => [n, 'action']));
    const all = new Set();
    const params = action?.params || [];
    const fromParam = params.length ? new RegExp(`(?<![\\w$.])(?:${params.map(esc).join('|')})(?![\\w$])`) : null;
    const assigns = [];
    for (let k = lo; k <= hi; k++) {
      for (const m of (valueLines[k] || '').matchAll(/\b(?:const|let|var)\s+(\{[^}=]*\}|\[[^\]=]*\]|[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=(?![=>])([^;]*)/g)) {
        const rhs = m[2];
        if (VERIFIED_IDENTITY.test(rhs) || CALLER_IDENTITY.test(rhs)) continue;
        // A token that has been verified or decoded yields the caller's identity, even though the
        // token itself came in with the request: const { userId } = jwt.verify(req.headers.authorization)
        if (TOKEN_IDENTITY_CALL.test(rhs)) continue;
        // A lookup result is the stored row, not the input: const post = await db.post.find(...)
        if (/\bawait\s+[\w$.]+\s*\.\s*(?:find|get|load|fetch|query|select)\w*\s*\(/i.test(rhs)) continue;
        assigns.push({ lhs: m[1], rhs, line: k });
      }
    }
    // Follow the value through intermediate names: const parsed = Schema.safeParse(Object.fromEntries(formData)),
    // then const { userId } = parsed.data; or const data = Schema.parse(...), then data.userId.
    const sourceOf = new Map();
    const lines = new Set();
    for (let changed = true, pass = 0; changed && pass < 4; pass++) {
      changed = false;
      const viaName = all.size ? new RegExp(`(?<![\\w$.])(?:${[...all].map(esc).join('|')})(?![\\w$])`) : null;
      for (const a of assigns) {
        let from = fromParam && fromParam.test(a.rhs) ? 'action'
          : REQUEST_INPUT.test(a.rhs) && !serverSetKey(a.rhs) ? 'request' : null;
        if (!from && viaName) {
          const hit = a.rhs.match(viaName);
          if (hit) from = sourceOf.get(hit[0]) || 'action';
        }
        if (!from) continue;
        lines.add(a.line);
        for (const n of a.lhs.match(/[A-Za-z_$][\w$]*/g) || []) {
          if (!all.has(n)) { all.add(n); sourceOf.set(n, from); changed = true; }
          if (ACTION_OWNER_PARAM.test(n) && !source.has(n)) source.set(n, from);
        }
      }
    }
    const result = { owner: [...source.keys()], source, sourceOf, lines, all: [...all], params, sig: action ? action.sig : -1, from: action ? action.from : -1 };
    callerChosenMemo.set(key, result);
    return result;
  };
  /**
   * Blanks caller-chosen values in lines `first`.. of the text, so `where: { id, authorId: userId }`
   * with userId an argument scopes nothing. A line that compares them with the verified identity
   * (if (userId !== session.userId)) is kept. In a Server Action signature every owner word goes
   * (userId: string, input: { userId: string }).
   */
  const withoutCallerChosen = (text, cc, first) => {
    if (!cc || (!cc.owner.length && !cc.all.length && !cc.params.length)) return text;
    const reps = [];
    // An owner key whose value is a caller-chosen name ({ ownerId: userId }) goes as a whole, before
    // the bare names, or the key would be left behind as evidence.
    // The value may be a call on such a name, wrapped or not: { userId: formData.get('userId') },
    // { userId: String(formData.get('userId')) }.
    const chosen = [...new Set([...cc.all, ...cc.owner, ...cc.params])];
    if (chosen.length) reps.push(new RegExp(`\\b(?:${OWNER_WORD})\\s*:\\s*(?:[A-Za-z_$][\\w$]*\\s*\\(\\s*)?(?:${chosen.map(esc).join('|')})(?![\\w$])(?:\\s*\\??\\.\\s*[A-Za-z_$][\\w$]*(?:\\s*\\([^)\\n]*\\))?)*`, 'gi'));
    if (cc.owner.length) reps.push(new RegExp(`(?<![\\w$.])(?:${cc.owner.map(esc).join('|')})(?![\\w$])(?!\\s*:)`, 'g'));
    const holders = [...new Set([...cc.params, ...cc.all])];
    if (holders.length) {
      const p = holders.map(esc).join('|');
      // input.userId, data?.ownerId, parsed.data.userId, formData.get('userId')
      reps.push(new RegExp(`(?<![\\w$.])(?:${p})(?:\\s*\\??\\.\\s*[A-Za-z_$][\\w$]*)*?\\s*\\??\\.\\s*(?:${OWNER_WORD})\\b`, 'gi'));
      reps.push(new RegExp(`(?<![\\w$.])(?:${p})\\s*\\??\\.\\s*get\\s*\\(\\s*['"][^'"\\n]*['"]\\s*\\)`, 'g'));
    }
    const ownerWords = new RegExp(`\\b(?:${OWNER_WORD})\\b`, 'gi');
    const inputProperty = new RegExp(`\\)\\s*\\??\\.\\s*(?:${OWNER_WORD})\\s*;?\\s*$`, 'i');
    return text.split('\n').map((l, k) => {
      const at = first + k;
      if (cc.sig >= 0 && at >= cc.sig && at <= cc.from) return l.replace(ownerWords, ' ');
      if (VERIFIED_IDENTITY.test(l) || CALLER_IDENTITY.test(l)) return l;
      // const userId = JSON.parse(formData.get('data')).userId: the property read off the input
      if (cc.lines.has(at)) l = l.replace(inputProperty, ')');
      return reps.reduce((t, re) => t.replace(re, ' '), l);
    }).join('\n');
  };
  const ownerCheckAt = (i) => {
    const [from, to] = ownerRange(i);
    const args = callerChosenAt(i);
    let end = i;
    for (let depth = parenDepth(codeLines[i] || ''); depth > 0 && end + 1 < Math.min(to, i + 8); ) depth += parenDepth(codeLines[++end] || '');
    if (hasOwnerEvidence(withoutCallerChosen(valueLines.slice(from, end + 1).join('\n'), args, from))) return { ok: true };
    const after = withoutNonEvidence(withoutCallerChosen(valueLines.slice(end + 1, to).join('\n'), args, end + 1)).split('\n');
    // Names and responses are read from the skeleton, so text inside strings is never one.
    const skel = getSkeletonLines(file);
    const lookupLine = skel[i] || '';
    const v = (lookupLine.match(/\b(?:const|let|var|val)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=(?!=)/) ||
      lookupLine.match(/^\s*(?:[\w<>\[\],.?]+\s+)?([A-Za-z_]\w*)\s*(?::[^=]+)?=(?!=)/) || [])[1];
    // Names that carry the object: the lookup variable and anything copied out of it afterwards
    // (const pdf = order.pdfUrl, const { pdfUrl } = order, const dto = toDto(order)).
    const names = new Set(v && !/^(?:return|await|if|else)$/.test(v) ? [v] : []);
    // A name after one dot is a field of something else (cart.order); after a spread's three dots
    // (const data = { ...order }) it is the object itself.
    const nameRe = (ns) => new RegExp(`(?:(?<=(?<![\\w$.])\\.\\.\\.)|(?<![\\w$.]))(?:${[...ns].map(n => n.replace(/\$/g, '\\$')).join('|')})(?![\\w$])`);
    let varRe = names.size ? nameRe(names) : null;
    // Django: an owner field is in the lookup itself, get_object_or_404(Order, pk=pk, user=request.user)
    // or a queryset already filtered that way. Read from the skeleton statement only.
    if (/\b\w+\s*=\s*request\.user\b/.test(skel.slice(i, end + 1).join('\n'))) return { ok: true };
    for (let k = 0; k < after.length; k++) {
      if (OWNER_EVIDENCE.test(after[k])) return { ok: true };
      if (!varRe) continue;
      const raw = skel[end + 1 + k] || '';
      // Django/DRF guards after the lookup, on the object just loaded: check_object_permissions
      // runs has_object_permission, and a request.user comparison that rejects. A guard before
      // the lookup, on another object, or without a reject is not an owner check.
      const ns = [...names].map(esc).join('|');
      if (new RegExp(`\\bcheck_object_permissions\\s*\\(\\s*request\\s*,\\s*(?:${ns})\\s*\\)`).test(raw)) return { ok: true };
      // `if order.owner != request.user:`, alone, after an `or`, or with a staff exception.
      // Any other `and` (`and settings.STRICT`) can switch the check off, on either side.
      const owner = `(?:${ns})(?:\\s*\\.\\s*\\w+)+`;
      const staff = 'not\\s+request\\.user\\.(?:is_staff|is_superuser)';
      const guard = raw.match(new RegExp(`^\\s*if\\b\\s*\\(?\\s*(?:[^:()]*\\bor\\s+)?(?:${staff}\\s+and\\s+)*(?:${owner}\\s*(?:!=|is\\s+not)\\s*request\\.user\\b(?:\\s*\\.\\s*(?:id|pk))?|request\\.user\\s*(?:!=|is\\s+not)\\s*${owner})\\s*(?:and\\s+${staff}\\s*)*\\)?\\s*:(.*)$`));
      if (guard) {
        // The branch has to end in raise/return at its own level: a log line, a return after
        // the branch, or a raise under a nested `if` does not reject every other user.
        const indentOf = l => l.match(/^\s*/)[0].length;
        const body = guard[1].trim() ? [guard[1]] : [];
        for (let n = end + 2 + k, level = null; !guard[1].trim() && n < end + 1 + after.length; n++) {
          const next = skel[n] || '';
          if (!next.trim()) continue;
          if (indentOf(next) <= indentOf(raw)) break;
          level ??= indentOf(next);
          if (indentOf(next) === level && !/^\s*[)\]}]/.test(next)) body.push(next);
        }
        const last = (body[body.length - 1] || '').split(';').map(s => s.trim()).filter(Boolean).pop() || '';
        if (/^(?:raise|return)\b/.test(last)) return { ok: true };
      }
      for (const stmt of raw.split(';')) {
        const assign = stmt.match(/^\s*(?:(?:const|let|var|val)\s+|[\w<>\[\],.?]+\s+)?([A-Za-z_$][\w$]*|\{[^}=]*\}|\[[^\]=]*\])\s*(?::[^=]+)?=(?![=>])(.*)$/);
        if (!assign || !varRe.test(assign[2])) continue;
        const before = names.size;
        for (const n of assign[1].match(/[A-Za-z_$][\w$]*/g) || []) {
          if (!NOT_A_NAME.test(n)) names.add(n);
        }
        if (names.size !== before) varRe = nameRe(names);
      }
      for (const re of RESPONSE_TAIL) {
        const m = raw.match(re);
        if (!m) continue;
        let tail = m[1];
        for (let n = k + 1, depth = parenDepth(raw); depth > 0 && n < Math.min(after.length, k + 8); n++) {
          const next = skel[end + 1 + n] || '';
          tail += '\n' + next;
          depth += parenDepth(next);
        }
        // Gated on the object's own state (if (post.isPublic) return res.json(post)): public by design.
        let cond = raw.slice(0, m.index);
        if (!/\bif\b/.test(cond)) {
          for (let p = k - 1; p >= 0; p--) {
            const prevLine = (skel[end + 1 + p] || '').trim();
            if (!prevLine) continue;
            if (/^(?:\}\s*)?(?:if|else\s+if|elif)\b.*(?:\{|:)\s*$/.test(prevLine)) cond = prevLine;
            break;
          }
        }
        if (/\b(?:if|elif)\b/.test(cond) && varRe.test(cond)) break;
        if (varRe.test(tail)) {
          const check = after.slice(k + 1).findIndex(l => OWNER_EVIDENCE.test(l));
          return { ok: false, leak: end + 2 + k, check: check === -1 ? null : end + 3 + k + check };
        }
        break;
      }
    }
    return { ok: false };
  };
  const NOT_A_NAME = /^(?:if|for|while|switch|catch|function|return|await|new|else|async)$/;
  /** True when a decorator or attribute sits directly above the signature on line `sigLine`. */
  const isDecorated = (sigLine) => {
    const skel = getSkeletonLines(file);
    let depth = 0;
    for (let k = sigLine - 1; k >= Math.max(0, sigLine - 12); k--) {
      const l = (skel[k] || '').trim();
      if (!l) continue; // blank, or a comment
      depth += (l.match(/\)/g) || []).length - (l.match(/\(/g) || []).length;
      if (depth > 0) continue; // inside a decorator written over several lines
      return /^[@[]/.test(l);
    }
    return false;
  };
  /**
   * Name and signature line of the helper whose body starts on line `start`, or null. Only
   * functions that cannot be an endpoint and whose callers are all in this file count: a plain
   * function or const that is not exported, a private or #private method, or in Python a _private
   * function or a def nested in another one. Anything decorated, or taking the request, is left out.
   */
  const helperOf = (start) => {
    let name = null;
    let sigLine = start;
    let params = '';
    if (file.ext === '.py') {
      const m = (codeLines[start] || '').match(/^([ \t]*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/);
      if (!m) return null;
      name = m[2];
      // Any module function or public method can be imported or routed to (a function view, a
      // Resource.get): only a _private one, or a def nested in another function, counts.
      let nested = false;
      for (let k = start - 1; k >= 0 && m[1].length; k--) {
        const l = codeLines[k] || '';
        if (!l.trim() || indentOf(l) >= m[1].length) continue;
        nested = /^\s*(?:async\s+)?def\s/.test(l);
        break;
      }
      if (!nested && !name.startsWith('_')) return null;
      params = (codeLines[start] || '').slice(m[0].length);
    } else {
      const open = skeleton.indexOf('{', lineStarts[start] ?? 0);
      const head = open < 0 ? null : functionHead(open);
      if (!head) return null;
      let m;
      if (head.arrow) {
        m = head.before.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?$/);
      } else {
        m = head.before.match(/\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*$/);
        if (!m) {
          m = head.before.match(/(?:^|[^\w$.#])(#?[A-Za-z_$][\w$]*)\s*$/);
          // A method: only a private one, which nothing outside the class can call or route to.
          if (m && !m[1].startsWith('#') && !/\bprivate\b/.test(head.before.slice(head.before.lastIndexOf('\n') + 1))) return null;
        }
      }
      name = m?.[1] || null;
      sigLine = lineAt(code, head.start) - 1;
      params = skeleton.slice(head.start, open);
      if (/\bexport\b/.test(codeLines[sigLine] || '')) return null;
    }
    if (!name || NOT_A_NAME.test(name) || isDecorated(sigLine)) return null;
    // Taking the request makes it a handler (getOrder(req, res), a function view), not a helper.
    if (/\b(?:req|request|res|response|ctx|context|reply|HttpRequest|HttpContext)\b/.test(params)) return null;
    return { name, line: sigLine };
  };
  // Declarations of a name, compiled once and compared by captured name (no per-helper RegExp).
  const DECLARATIONS = file.ext === '.py'
    ? [/^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/]
    : [
      /\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/g, // function load(
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g, // const load =
      // public <T extends Order> T load(   @Override Order load(   private load(
      /^\s*(?:(?!(?:return|await|yield|throw|new|else|typeof|void|delete|case|in|of|do)\b)[\w<>\[\],.?@]+\s+)+(#?[A-Za-z_$][\w$]*)\s*\(/,
      /^\s*(?:(?:async|static|get|set)\s+|\*\s*)*(#?[A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::[^;{}()]*)?\{/ // load(id) {
    ];
  const declaresName = (l, name) => DECLARATIONS.some(re => re.global
    ? [...l.matchAll(re)].some(m => m[1] === name)
    : l.match(re)?.[1] === name);
  let identLines = null;
  /** Skeleton lines on which the identifier `name` occurs, from one index built per file. */
  const linesWith = (name) => {
    if (!identLines) {
      identLines = new Map();
      getSkeletonLines(file).forEach((l, k) => {
        for (const [w] of l.matchAll(/#?[A-Za-z_$][\w$]*/g)) {
          let a = identLines.get(w);
          if (!a) identLines.set(w, (a = []));
          if (a[a.length - 1] !== k) a.push(k);
        }
      });
    }
    return identLines.get(name) || [];
  };
  /**
   * When the lookup at line i sits in a helper whose every use in this file is a call followed by
   * an owner check, the lines of those calls; otherwise null. Any other use keeps the finding
   * HIGH: a second declaration of the name, a bare reference (router.get(path, getOrder),
   * .map(loadOrder), module.exports = { loadOrder }), or no call at all.
   */
  const ownerCheckedCallers = (i) => {
    const fn = enclosingFunctionLines(i);
    if (!fn) return null;
    if (callerMemo.has(fn[0])) return callerMemo.get(fn[0]);
    let result = null;
    const helper = helperOf(fn[0]);
    if (helper) {
      // Uses are read from the skeleton: a name in a comment or string is not a use.
      const skel = getSkeletonLines(file);
      const name = helper.name;
      const calls = [];
      let ok = true;
      for (const k of linesWith(name)) {
        if (k >= helper.line && k <= fn[1]) continue;
        const l = skel[k] || '';
        if (declaresName(l, name)) { ok = false; break; }
        for (let at = l.indexOf(name); at !== -1; at = l.indexOf(name, at + 1)) {
          const end = at + name.length;
          if (/[\w$]/.test(l[end] || '')) continue;
          const prev = l[at - 1] || '';
          if (/[\w$#]/.test(prev) || (prev === '.' && !/\b(?:this|self)\.$/.test(l.slice(Math.max(0, at - 5), at)))) continue;
          if (!/^\s*\(/.test(l.slice(end))) { ok = false; break; } // a bare reference: router.get(p, getOrder)
          if (calls[calls.length - 1] !== k) calls.push(k);
        }
        if (!ok) break;
      }
      // A call whose own function cannot be told (a brace-less arrow handler) is not checked: the
      // uncut window around it could borrow a neighbouring route's evidence.
      if (ok && calls.length && calls.every(k => enclosingFunctionLines(k) && ownerCheckAt(k).ok)) result = calls.map(k => k + 1);
    }
    callerMemo.set(fn[0], result);
    return result;
  };
  // A service function whose every caller in the project passes the authenticated user's own id
  // (getCurrentUser(req.auth.user.id)) is keyed by the caller, not by a client-chosen reference.
  const CALLER_IDENTITY = /\b(?:req|request|ctx)\s*\.\s*(?:user|auth|session|state\s*\.\s*user)\b|\bsession\??\.user\b|\b(?:currentUser|loggedInUser|authUser|authenticatedUser)\b/;
  const calledWithIdentityMemo = new Map();
  const calledWithCallerIdentity = (i) => {
    if (!JS_ROUTE_EXTS.has(file.ext) || !project?.filesByRel) return false;
    const fn = enclosingFunctionLines(i);
    if (!fn) return false;
    const head = (codeLines[fn[0]] || '');
    const name = (head.match(/\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(/) || head.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/) || head.match(/\bexports\s*\.\s*([A-Za-z_$][\w$]*)\s*=/) || [])[1];
    if (!name || NOT_A_NAME.test(name)) return false;
    if (calledWithIdentityMemo.has(name)) return calledWithIdentityMemo.get(name);
    const callRe = new RegExp(`(?<![\\w$])${name.replace(/\$/g, '\\$')}\\s*\\(`, 'g');
    let calls = 0;
    let allIdentity = true;
    for (const [otherRel, other] of project.filesByRel) {
      if (otherRel === relPath || !JS_ROUTE_EXTS.has(other.ext)) continue;
      if (isTestPath(otherRel) || /\.(?:spec|test)\.[cm]?[jt]sx?$/i.test(otherRel)) continue; // tests call with fixtures
      const otherSkel = getSkeleton(other);
      if (!otherSkel || !otherSkel.includes(name)) continue;
      const otherCode = getCode(other);
      for (const c of otherSkel.matchAll(callRe)) {
        if (/\bfunction\s*\*?\s*$/.test(otherSkel.slice(Math.max(0, c.index - 12), c.index))) continue; // a declaration
        const [o, e] = balancedRange(otherSkel, c.index + c[0].length - 1);
        calls++;
        if (!CALLER_IDENTITY.test(otherCode.slice(o, e + 1))) allIdentity = false;
      }
    }
    const verdict = calls > 0 && allIdentity;
    calledWithIdentityMemo.set(name, verdict);
    return verdict;
  };
  // A lookup keyed by another id taken from the route: a parent (OrderItem.findAll({ where: { orderId:
  // req.params.id } })), a user (where: { userId: req.params.userId }) or a Mongo _id. Only route
  // params count (a body captchaId is not a record someone owns). Case-sensitive, so a field like
  // `paid` is not read as an id.
  const PARENT_LOOKUP = /\.(?:find(?:All|One|Many|First)?|findAndCountAll|count|delete(?:Many|One)?|destroy|update(?:Many)?)\s*\(\s*\{\s*(?:where\s*:\s*\{\s*)?['"]?(?:_id|[a-z]\w*Id|[a-z]\w*_id)['"]?\s*:\s*(?:req|request|ctx)\s*\.\s*params\b/;
  // The whole request body handed to a write: create(req.body), update({ ...req.body }),
  // Model.update(req.body, { where }), Object.assign(row, req.body), Prisma's data: req.body.
  const MASS_ASSIGNMENT = [
    /(?:\.create|\.update|\.insert)\s*\(\s*(?:\{\s*\.\.\.\s*)?(?:req\.body|request\.body)\s*(?:\}\s*)?[,)]/i,
    /(?:\.create|\.update|\.insert)\s*\(\s*params\s*\)/i,
    /\.set\s*\(\s*(?:req|request)\.body\s*\)/,
    /\bObject\.assign\s*\(\s*[\w$.]+\s*,\s*(?:\{\s*\.\.\.\s*)?(?:req|request)\.body\s*[,)}]/,
    /\.(?:create|update|upsert|insert)\w*\s*\(.*\bdata\s*:\s*(?:\{\s*\.\.\.\s*)?(?:req|request)\.body\s*[,}]/
  ];
  for (let i = 0; i < lines.length; i++) {
    const line = codeLines[i] || '';
    const rawLine = lines[i];
    if (!line.trim()) continue;

    // Pattern: findById(req.params.id) / EF Core FindAsync(id) / Spring Data findById without owner check.
    // Writes by id count as much as reads: findByIdAndUpdate, delete({ where: { id } }), deleteOne({ _id }).
    // A call whose arguments start on the following lines (find({\n where: {\n 'id': req.body.id) is
    // matched as one statement.
    const probe = /\.\w+\s*\(\s*\{?\s*$/.test(line)
      ? [line, ...codeLines.slice(i + 1, i + 4)].map(l => (l || '').trim()).join(' ')
      : line;
    if (/\.(?:findById(?:And(?:Update|Delete|Remove))?|findByPk)\s*\([^)]*?(?:id|req\.params|\$id)|\.(?:find(?:Unique|First|One|All)?(?:OrThrow)?|delete(?:Many)?|update(?:Many)?|destroy)\s*\(\s*\{\s*where\s*:\s*\{\s*(?:id\b|['"]id['"])|\.update\s*\([^;\n]*?,\s*\{\s*where\s*:\s*\{\s*(?:id\b|['"]id['"])|\.(?:deleteOne|updateOne|update|remove|findOneAndUpdate|findOneAndDelete|findOneAndRemove)\s*\(\s*\{\s*_id\s*:\s*(?:req|request|ctx)\b|\.FindAsync\s*\(\s*(?:id|orderId|userId|accountId|itemId)\b|\.FirstOrDefault(?:Async)?\s*\(\s*[a-zA-Z0-9_]+\s*=>\s*[a-zA-Z0-9_]+\.Id\s*==\s*id\b|filter_by\(id=|\.filter\([a-zA-Z_]+\.id\s*==\s*id|\.objects\.(?:get|filter)\(\s*(?:id|pk)\s*=\s*[a-zA-Z_]\w*\s*\)|\bget_object_or_404\s*\((?!\s*self\s*\.\s*queryset\b).*\b(?:id|pk)\s*=/i.test(probe) ||
        PARENT_LOOKUP.test(probe)) {
      // Lookup keyed by the caller's own identity is not an object reference from the client
      const keyedByCaller = /\(\s*(?:req\.user|request\.user|loggedInUser|currentUser|authenticatedUser|authUser|session\.user)\b[\w.?]*\s*[,)]/.test(probe) ||
        /\.(?:findById|findByPk)\s*\(\s*user\??\.id\s*[,)]/.test(probe) ||
        /\b_?id\s*:\s*(?:req\.user|request\.user|loggedInUser|currentUser|authenticatedUser|authUser|session\??\.user|ctx\.user|ctx\.state\.user)\b/.test(probe);
      // The call must be code, not text in a string (rule metadata, a demo snippet).
      const skelProbe = [i, i + 1, i + 2, i + 3].slice(0, probe === line ? 1 : 4).map(k => getSkeletonLines(file)[k] || '').join(' ');
      const inCode = /\.(?:findById\w*|findByPk|find\w*|delete\w*|update\w*|destroy|remove|FindAsync|FirstOrDefault\w*|filter_by|filter|get)\s*\(|\bget_object_or_404\s*\((?!\s*self\s*\.\s*queryset\b)/.test(skelProbe);
      const ownerCheck = keyedByCaller || !inCode ? { ok: true } : ownerCheckAt(i);
      const hasOwnerCheck = ownerCheck.ok;

      // passport.deserializeUser loads the session's own user: the id is not client input
      const sessionLoader = /\bdeserializeUser\s*\(/.test(codeLines.slice(Math.max(0, i - 3), i + 1).join('\n'));
      if (!hasOwnerCheck && !sessionLoader && !DATA_SCRIPT_PATH.test(relPath) && !calledWithCallerIdentity(i) &&
          !/^\s*['"`]/.test(line) &&
          // A property holding the pattern as text (rule metadata, docs), not `update(id, { title: x })`
          !/^\s*(?:vulnerableCode|content|example|sample|snippet|pattern|description|hypothesis|title|lineNumber|isTarget)\s*[:=]/i.test(line)) {
        // Load-then-check through a helper: the callers here check ownership, so this is a hint
        // to confirm callers elsewhere do too, not a missing check.
        const callers = ownerCheckedCallers(i);
        const requestScope = probe.match(new RegExp(SCOPE_FROM_REQUEST.source, 'i'));
        // An owner check that only passes on a caller-chosen value: name that value.
        const cc = !callers && !ownerCheck.check ? callerChosenAt(i) : null;
        const [wFrom, wTo] = ownerRange(i);
        const wText = valueLines.slice(wFrom, wTo).join('\n');
        const chosenName = cc && hasOwnerEvidence(wText)
          ? (cc.owner.find(n => new RegExp(`(?<![\\w$.])${esc(n)}(?![\\w$])(?!\\s*:)`).test(valueLines.slice(Math.max(wFrom, cc.from + 1), wTo).join('\n'))) ||
            ((cc.params.length || cc.all.length) ? (wText.match(new RegExp(`(?<![\\w$.])(?:${[...new Set([...cc.params, ...cc.all])].map(esc).join('|')})(?:\\s*\\??\\.\\s*[A-Za-z_$][\\w$]*)*?\\s*\\??\\.\\s*(?:${OWNER_WORD})\\b`, 'i')) || [])[0] : null))
          : null;
        const chosenFrom = chosenName ? (cc.source.get(chosenName) || cc.sourceOf.get(chosenName.split(/\s*\??\.\s*/)[0]) || 'action') : null;
        findings.push({
          ruleId: 'AUTH-003',
          severity: callers ? 'LOW' : 'HIGH',
          title: 'Potential BOLA / IDOR: Object Query without Ownership Scope',
          file: relPath,
          line: i + 1,
          snippet: rawLine.trim(),
          description: callers
            ? `Helper queries an object by identifier without an ownership filter. ${callers.length > 1 ? `Its callers in this file (lines ${callers.join(', ')}) check` : `Its caller in this file (line ${callers[0]}) checks`} ownership after the lookup; make sure every other caller does too.`
            : ownerCheck.check
              ? `The handler sends the object back (line ${ownerCheck.leak}) before its ownership check (line ${ownerCheck.check}), so any caller can read it through that early response.`
              : chosenName && chosenFrom === 'action'
                ? `The ownership check uses \`${chosenName.replace(/\s+/g, '')}\`, which comes from the arguments of this Server Action. The caller sends every argument (and every form field), so they choose whose record this is. Take the user from the session instead (const { userId } = await verifySession()).`
              : chosenName
                ? `The ownership check uses \`${chosenName}\`, which is read from the request (a header, query, body or route parameter), so the caller chooses whose record this is. Take it from the verified identity (token claims or the server session); if a gateway sets it, make sure clients cannot send it.`
              : requestScope
                ? `The query is scoped by \`${requestScope[0].split(/\s*(?::|={2,3})\s*/)[0].replace(/^.*\./, '')}\`, but its value comes from the request, so the caller chooses whose records they read. Take it from the verified identity (token claims or the server session).`
                : 'Database query queries an object directly by identifier without validating ownership against the authenticated user/tenant session.',
          remediation: callers
            ? 'Keep the owner check at every call site, or move it into the helper: findOne({ where: { id, userId } }).'
            : ownerCheck.check
              ? 'Check ownership right after the lookup, before any response that uses the object, or scope the query: findOne({ where: { id, userId: req.user.id } }).'
              : 'Scope the query to the authenticated user: db.item.findFirst({ where: { id, userId: req.user.id } })'
        });
      }
    }

    // Pattern: Mass Assignment
    if (!/^\s*(?:description|hypothesis|message|summary|detail|doc|comment|prompt|title)\w*\s*[:=]/i.test(line) &&
        !/^\s*['"`]/.test(line) &&
        !line.trim().startsWith('//') && !line.trim().startsWith('*') &&
        MASS_ASSIGNMENT.some(re => re.test(line))) {
      findings.push({
        ruleId: 'AUTH-005',
        severity: 'MEDIUM',
        title: 'Mass Assignment: Unfiltered Request Body Assigned to Model',
        file: relPath,
        line: i + 1,
        snippet: line.trim(),
        description: 'Entire request body is passed directly to database mutation. Attackers can inject privileged fields (e.g. role, isAdmin, balance).',
        remediation: 'Use a strict DTO or pick only allowed fields: const { name, bio } = req.body; await db.user.update({ data: { name, bio } });'
      });
    }

    // Pattern: Sensitive Data Exposure in API response
    if (!line.includes('.test(') && /(?:res\.json|Response\.json)\s*\(?.*?(?:password_hash|passwordHash|hashed_password|salt|secret_key)\b/i.test(line)) {
      findings.push({
        ruleId: 'AUTH-007',
        severity: 'HIGH',
        title: 'Sensitive Data Exposure: Password Hash or Secret in Response',
        file: relPath,
        line: i + 1,
        snippet: line.trim(),
        description: 'Response payload appears to serialize sensitive user attributes such as password_hash or salt.',
        remediation: 'Exclude password hashes and internal credentials before returning user models: delete user.password_hash or use a sanitized DTO.'
      });
    }
  }

  return findings;
}
