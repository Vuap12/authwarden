import path from 'path';
import { readText, getCode, getSkeleton, balancedRange, bodyBraceAfter } from '../utils/fileContext.js';
import { bodyEnforces, identityVariables, patternBindings, swallowingTries, surely, IDENTITY_CALL, LOOKUP_ARGS } from './authContext.js';

/**
 * Auth checks made in a function the handler calls, in the same file or in another project file:
 *
 *   const owner = await currentUserId();   // lib/user.ts: calls verifySession(), or throws without a session
 *
 * A helper protects its caller only when it cannot return to it for an anonymous request:
 *   'throws'   - it throws or redirects without a session: calling it is enough
 *   'responds' - it returns a 401 / 403 response: the caller has to return that response
 *   'answers'  - it returns the session, or null: the caller has to reject a missing value
 */

// `return` in a helper only goes back to the caller. NextResponse.redirect() builds a response, it does not throw.
const THROWS = /\bthrow\b|(?<![.\w$])(?:redirect|permanentRedirect|redirectToSignIn|unauthorized|forbidden|notFound)\s*\(|\bPromise\s*\.\s*reject\s*\(/;
const RESPONDS = /\breturn\b[^;]*\b40[13]\b/;
const NOT_A_CALLEE = /^(?:if|for|while|switch|catch|function|return|await|new|typeof|async|super|import|require|String|Number|Boolean|Object|Array|JSON|Promise|Error|Date|Math|parseInt|parseFloat)$/;
// How many calls away from the handler a check is still followed
const MAX_HOPS = 3;
const EXTS = ['', '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.tsx', '/index.js', '/index.mjs'];

const esc = (s) => s.replace(/\$/g, '\\$');
const relOf = (file) => file.relative.replace(/\\/g, '/');

/** End of an expression starting at `from`: first `;`, `,`, closing bracket or line break at depth 0. */
function expressionEnd(skel, from) {
  let depth = 0;
  for (let i = from; i < skel.length; i++) {
    const ch = skel[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) { if (--depth < 0) return i; }
    else if (depth === 0 && (ch === ';' || ch === ',' || (ch === '\n' && !/^\s*[.?:&|]/.test(skel.slice(i + 1, i + 40)) && skel.slice(from, i).trim()))) return i;
  }
  return skel.length;
}

/** Index of the body of an arrow function whose parameter list closes at `close`, or -1. */
function arrowBodyAt(skel, close) {
  let i = close + 1;
  while (/\s/.test(skel[i] || '')) i++;
  if (skel[i] === ':') {
    // : ((req: Request) => Promise<Response>) => { ... }: an arrow inside brackets belongs to the return type
    let depth = 0;
    const max = Math.min(skel.length, close + 600);
    for (i++; i < max; i++) {
      const ch = skel[i];
      if (ch === '=' && skel[i + 1] === '>') { if (depth === 0) break; i++; continue; }
      if ('([{<'.includes(ch)) depth++;
      else if (')]}>'.includes(ch)) depth--;
      else if (ch === ';' && depth === 0) return -1;
    }
  }
  if (skel.slice(i, i + 2) !== '=>') return -1;
  i += 2;
  while (/\s/.test(skel[i] || '')) i++;
  return i;
}

/** True for a TypeScript overload: function f(a: string): Handler; */
function isOverload(skel, close) {
  let depth = 0;
  for (let i = close + 1; i < Math.min(skel.length, close + 600); i++) {
    const ch = skel[i];
    if (ch === '{' && depth === 0 && !/[:|&,(<=?]\s*$/.test(skel.slice(close, i))) return false;
    if ('([{<'.includes(ch)) depth++;
    else if (ch === '>' && skel[i - 1] === '=') continue;
    else if (')]}>'.includes(ch)) depth--;
    else if (depth === 0 && (ch === ';' || /^\n\s*(?:export\b|(?:async\s+)?function\b)/.test(skel.slice(i, i + 40)))) return true;
  }
  return false;
}

const TYPE_PARAMS = '(?:<(?:[^<>()]|<[^<>]*>)*>\\s*)?';
const rangeOf = (skel, open) => balancedRange(skel, open, skel.length);

/** { from, to, async, params } of the function declared under `name` (null: the default export), or null. */
function findFunction(skel, name) {
  const declared = new RegExp(name ? `\\b(async\\s+)?function\\s+${esc(name)}\\s*(?:<[^(]*>)?\\(` : '\\bexport\\s+default\\s+(async\\s+)?function\\s*[\\w$]*\\s*\\(', 'g');
  for (const fn of skel.matchAll(declared)) {
    const params = rangeOf(skel, fn.index + fn[0].length - 1);
    if (isOverload(skel, params[1])) continue;
    const brace = bodyBraceAfter(skel, params[1]);
    if (brace === -1) return null;
    const [from, to] = rangeOf(skel, brace);
    return { from, to, async: Boolean(fn[1]), params };
  }
  // const name = async () => {}, const name = cache(async () => {}), export default cache(async () => {})
  const start = name ? `\\b(?:const|let|var)\\s+${esc(name)}\\s*(?::[^=;]+)?=\\s*` : '\\bexport\\s+default\\s+';
  const decl = new RegExp(`${start}(?:(?:React\\s*\\.\\s*)?cache\\s*(?:<[^(]*>)?\\(\\s*)?(async\\s*)?(?:(function\\s*[\\w$]*\\s*)?${TYPE_PARAMS}\\(|([A-Za-z_$][\\w$]*)\\s*=>\\s*)`).exec(skel);
  if (!decl) return null;
  return functionFrom(skel, decl.index + decl[0].length, { async: Boolean(decl[1]), keyword: Boolean(decl[2]), single: decl[3] });
}

/** The function whose head ends at `end`: after its "(", or after "x => " for a `single` parameter. */
function functionFrom(skel, end, { async, keyword, single }) {
  let at = end;
  let params = [end - 1, end - 1];
  if (single) {
    const p = skel.lastIndexOf(single, end);
    params = [p - 1, p + single.length];
  } else {
    params = rangeOf(skel, end - 1);
    at = keyword ? bodyBraceAfter(skel, params[1]) : arrowBodyAt(skel, params[1]);
    if (at === -1) return null;
  }
  const [from, to] = skel[at] === '{' ? rangeOf(skel, at) : [at, expressionEnd(skel, at) - 1];
  return { from, to, async, params };
}

const blank = (text) => text.replace(/[^\n]/g, ' ');

/**
 * The body with everything that runs only under a condition taken out: calls and nested checks inside
 * if / else / switch / loop bodies. What such a branch does to the request (throw, redirect, return)
 * stays, so `if (!session) throw` still reads as a check while `if (!skipAuth) { await requireUser() }`
 * does not. Same length as the input.
 */
function unconditional(skel) {
  let out = skel;
  const strip = (from, to) => {
    const cleaned = out.slice(from, to)
      // an arrow function made in the branch is not run there: error = () => unauthorized()
      .replace(/=>\s*[\w$.]+\s*\([^()]*\)/g, blank)
      .replace(/\bif\b/g, blank)
      .replace(/(?<![\w$])([A-Za-z_$][\w$.]*)(?=\s*\()/g, (name) => THROWS.test(name + '(') || /^(?:status|sendStatus|json|Response|NextResponse[\w.]*)$/.test(name) ? name : blank(name));
    out = out.slice(0, from) + cleaned + out.slice(to);
  };
  for (const m of skel.matchAll(/\b(?:(?:if|switch|for|while)\s*(?:await\s*)?\(|else\b)/g)) {
    let k = m.index + m[0].length;
    if (m[0].endsWith('(')) k = balancedRange(skel, k - 1)[1] + 1;
    while (/\s/.test(skel[k] || '')) k++;
    if (/^if\b/.test(skel.slice(k, k + 3))) {
      // else if (...): its condition is only reached when the first one was false
      strip(k, Math.min(skel.length, balancedRange(skel, skel.indexOf('(', k))[1] + 1));
      continue;
    }
    strip(k, skel[k] === '{' ? balancedRange(skel, k)[1] + 1 : expressionEnd(skel, k));
  }
  return out;
}

/** Applies surely() to the branch of every outermost `if`. */
function refusals(skel, code) {
  let out = skel;
  let done = 0;
  for (const m of skel.matchAll(/\bif\s*\(/g)) {
    if (m.index < done) continue;
    let k = balancedRange(skel, m.index + m[0].length - 1)[1] + 1;
    while (/\s/.test(skel[k] || '')) k++;
    if (skel[k] !== '{') continue;
    done = balancedRange(skel, k)[1] + 1;
    out = out.slice(0, k) + surely(skel.slice(k, done), code.slice(k, done)) + out.slice(done);
  }
  return out;
}

// A database write: db.post.create(...), prisma.user.update(...), db.insert(posts), supabase.from('posts').delete()
const DB_WRITE = /(?<![\w$.])(?:db|prisma|database|\w*Prisma|prismaClient|drizzle)(?:\s*\.\s*([\w$]+))?\s*\.\s*(?:create|createMany|createManyAndReturn|update|updateMany|upsert|delete|deleteMany|insert|insertOne|insertMany|updateOne|deleteOne)\s*\(|\.\s*from\s*\([^()]*\)\s*\.\s*(?:insert|update|upsert|delete)\s*\(/g;
// Bookkeeping that may come before the check: audit and rate-limit rows, expired sessions
const BOOKKEEPING = /log|audit|attempt|rate|limit|metric|event|analytic|session|token|visit/i;

/** Blanks the bodies of functions declared inside a body: they run when called, not where they are written. Those around `at` stay. */
function withoutInnerFunctions(skel, at = -1) {
  let out = skel;
  for (const m of skel.matchAll(/=>\s*|\bfunction\b[^({]*\(/g)) {
    let from = m.index + m[0].length;
    if (m[0].endsWith('(')) {
      from = bodyBraceAfter(skel, balancedRange(skel, from - 1)[1]);
      if (from === -1) continue;
    }
    const to = skel[from] === '{' ? rangeOf(skel, from)[1] + 1 : expressionEnd(skel, from);
    if (from <= at && at < to) continue;
    out = out.slice(0, from) + blank(out.slice(from, to)) + out.slice(to);
  }
  return out;
}

/** Splits an argument or parameter list, (start, end) exclusive of its brackets, at top-level commas: [[from, to], ...]. */
function listRanges(skel, start, end) {
  const out = [];
  let depth = 0;
  let from = start;
  for (let i = start; i < end; i++) {
    const ch = skel[i];
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    else if (ch === '<' && /[\w$]/.test(skel[i - 1] || '')) depth++;
    else if (ch === '>' && skel[i - 1] !== '=' && depth > 0) depth--;
    else if (ch === ',' && depth === 0) { out.push([from, i]); from = i + 1; }
  }
  if (skel.slice(from, end).trim()) out.push([from, end]);
  return out;
}

/** Local name a destructuring pattern gives to property `key`, or null: { handler: run = noop } gives "run". */
function boundName(pattern, key) {
  const text = pattern.trim();
  if (text[0] !== '{') return null;
  const close = balancedRange(text, 0, text.length)[1];
  for (const [a, b] of listRanges(text, 1, close)) {
    const m = text.slice(a, b).trim().match(/^([A-Za-z_$][\w$]*)\s*(?::\s*([A-Za-z_$][\w$]*))?\s*(?:=(?!>)[\s\S]*)?$/);
    if (m && m[1] === key) return m[2] || m[1];
  }
  return null;
}

/**
 * The code that has run when execution reaches `at`: what comes before it, without inner functions that
 * end before it, without branches it is not in, and with the conditions around it blanked.
 * around: [{ cond: [from, to], negated }] of the `if`s whose branch holds `at`.
 */
function pathTo(skel, code, at) {
  let out = withoutInnerFunctions(skel, at);
  const around = [];
  const cut = (a, b) => { out = out.slice(0, a) + blank(out.slice(a, b)) + out.slice(b); };
  for (const m of skel.slice(0, at).matchAll(/\b(if|for|while|switch)\s*(?:await\s*)?\(/g)) {
    const cond = rangeOf(skel, m.index + m[0].length - 1);
    if (cond[1] >= at) continue; // in the condition itself
    let k = cond[1] + 1;
    while (/\s/.test(skel[k] || '')) k++;
    const end = skel[k] === '{' ? rangeOf(skel, k)[1] + 1 : expressionEnd(skel, k) + 1;
    if (at < end) {
      if (m[1] === 'if') around.push({ cond, negated: false });
      cut(m.index, cond[1] + 1);
      continue;
    }
    const other = m[1] === 'if' ? skel.slice(end, end + 200).match(/^\s*else\b\s*/) : null;
    if (!other) continue;
    const e = end + other[0].length;
    const elseEnd = skel[e] === '{' ? rangeOf(skel, e)[1] + 1 : /^if\b/.test(skel.slice(e, e + 3)) ? chainEnd(skel, e) : expressionEnd(skel, e) + 1;
    if (e <= at && at < elseEnd) {
      around.push({ cond, negated: true });
      cut(m.index, e);
    }
  }
  // In a catch or finally block, what the try block was meant to do may not have happened
  for (const m of skel.slice(0, at).matchAll(/\btry\s*\{/g)) {
    const body = rangeOf(skel, m.index + m[0].length - 1);
    if (body[1] >= at) continue;
    const rest = skel.slice(body[1] + 1).match(/^\s*catch\s*(?:\([^)]*\)\s*)?\{/);
    const caught = rest ? rangeOf(skel, body[1] + rest[0].length) : null;
    const from = (caught || body)[1] + 1;
    const last = skel.slice(from).match(/^\s*finally\s*\{/);
    const final = last ? rangeOf(skel, from + last[0].length - 1) : null;
    if ([caught, final].some(b => b && b[0] < at && at < b[1])) cut(body[0] + 1, body[1]);
  }
  return { before: unconditional(refusals(out.slice(0, at), code.slice(0, at))), around };
}

const CREDENTIAL_NAME = /(?:session|user|token|key|auth(?:entication|orization|header)?|credentials?|jwt|claims)$/i;
const SETTING_NAME = /skip|optional|allow|public|requir|disabl|enabl|^is|^has/i;
/**
 * Blanks the branch of an `if` that only some anonymous callers enter: if (!session && opts.required),
 * if (!session && !isPublic(req)). `if (!session && !apiKey)` stays: nobody without either gets by.
 */
function forEveryone(skel, ids) {
  let out = skel;
  for (const m of skel.matchAll(/\bif\s*\(/g)) {
    const cond = rangeOf(skel, m.index + m[0].length - 1);
    const text = skel.slice(cond[0] + 1, cond[1]);
    if (!text.includes('&&')) continue;
    const absent = (part) => {
      const name = (part.trim().match(/^!\s*([A-Za-z_$][\w$]*)[\w$?.]*$/) || [])[1];
      return Boolean(name) && (ids.has(name) || (CREDENTIAL_NAME.test(name) && !SETTING_NAME.test(name)));
    };
    if (text.split('&&').every(absent)) continue;
    let k = cond[1] + 1;
    while (/\s/.test(skel[k] || '')) k++;
    const end = skel[k] === '{' ? rangeOf(skel, k)[1] + 1 : expressionEnd(skel, k);
    out = out.slice(0, m.index) + blank(out.slice(m.index, end)) + out.slice(end);
  }
  return out;
}

/** End of an if / else if / else chain that starts at `from`. */
function chainEnd(skel, from) {
  let k = rangeOf(skel, skel.indexOf('(', from))[1] + 1;
  while (/\s/.test(skel[k] || '')) k++;
  const end = skel[k] === '{' ? rangeOf(skel, k)[1] + 1 : expressionEnd(skel, k) + 1;
  const other = skel.slice(end, end + 200).match(/^\s*else\b\s*/);
  if (!other) return end;
  const e = end + other[0].length;
  if (/^if\b/.test(skel.slice(e, e + 3))) return chainEnd(skel, e);
  return skel[e] === '{' ? rangeOf(skel, e)[1] + 1 : expressionEnd(skel, e) + 1;
}

/** Where a body uses a function it was given: called, returned, or passed on as argument `index` (property `key`) of `callee`. */
function usesOf(skel, name) {
  const out = [];
  const pattern = name.includes('.') ? name.split('.').map(esc).join('\\s*\\??\\.\\s*') : esc(name);
  for (const m of skel.matchAll(new RegExp(`(?<![\\w$.])${pattern}(?![\\w$])`, 'g'))) {
    const before = skel.slice(Math.max(0, m.index - 80), m.index);
    const after = skel.slice(m.index + m[0].length, m.index + m[0].length + 200);
    if (/\btypeof\s+$/.test(before) || /^\s*(?:=(?!=)|:(?!:)|=>)/.test(after)) continue;
    if (/^\s*!?\s*(?:\?\.\s*)?(?:<[^()]*>\s*)?\(/.test(after)) { out.push({ at: m.index, call: true }); continue; }
    if (/(?:\breturn|=>)\s*$/.test(before)) { out.push({ at: m.index, call: true }); continue; }
    // the bracket it sits in, and an object literal around that
    let key = null;
    let from = m.index;
    let depth = 0;
    let i = m.index - 1;
    for (; i >= 0; i--) {
      const ch = skel[i];
      if (')]}'.includes(ch)) depth++;
      else if ('([{'.includes(ch)) {
        if (depth-- > 0) continue;
        if (ch === '{' && key === null && /[(,]\s*$/.test(skel.slice(Math.max(0, i - 40), i))) {
          key = (skel.slice(Math.max(0, from - 60), from).match(/([A-Za-z_$][\w$]*)\s*:\s*$/) || [])[1] || name;
          from = i;
          depth = 0;
          continue;
        }
        break;
      } else if (ch === ';' && depth === 0) break;
    }
    if (i < 0 || skel[i] !== '(') continue;
    const callee = (skel.slice(Math.max(0, i - 120), i).match(/([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*(?:<[^()]*>\s*)?$/) || [])[1];
    if (!callee || /^(?:if|while|switch|for|typeof|Boolean|catch|function)$/.test(callee)) continue;
    const index = listRanges(skel, i + 1, rangeOf(skel, i)[1]).findIndex(([a, b]) => a <= from && from < b);
    out.push({ at: m.index, call: false, callee: callee.replace(/\s+/g, ''), index, key, open: i });
  }
  return out;
}

// Callbacks that may never run, or run after the caller has moved on: an empty list has no items, .catch() needs an error
const DEFERRING = /(?:\.\s*(?:forEach|map|flatMap|filter|some|every|find|findIndex|reduce|catch|on|once|addEventListener)|(?<![\w$.])(?:setTimeout|setInterval|setImmediate|queueMicrotask|after|waitUntil)|\bprocess\s*\.\s*nextTick)\s*(?:<[^()]*>)?\(\s*$/;

/** True when the callback in [from, to) does what the body is for: no write outside it, and its own write or no later await. */
function holdsTheWork(skel, from, to) {
  let own = false;
  for (const m of skel.matchAll(DB_WRITE)) {
    if (m[1] && BOOKKEEPING.test(m[1])) continue;
    if (m.index < from || m.index >= to) return false;
    own = true;
  }
  return own || !/\bawait\b/.test(skel.slice(to));
}

/**
 * Blanks the inner functions that are not known to run: a named one the body never calls or passes on
 * (outside a branch), and callbacks such as list.forEach(...). Other callbacks stay, since a wrapper
 * runs them: db.$transaction(async (tx) => { await requireUser(); ... }).
 * With `work`, a list callback also stays when the work it guards is done in it, not after it:
 * ids.map(async (id) => { await requireUser(); await db.post.delete(...); }).
 */
function withoutDeferred(skel, { work = false } = {}) {
  if (!/=>|\bfunction\b/.test(skel)) return skel;
  let out = skel;
  let straight = null;
  for (const m of skel.matchAll(/(?:\basync\s*)?(?:\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?::[^=;{}]*)?|(?<![\w$.])[A-Za-z_$][\w$]*\s*)=>\s*|(?:\basync\s+)?\bfunction\b\s*([\w$]*)[^({]*\(/g)) {
    let from = m.index + m[0].length;
    const before = skel.slice(Math.max(0, m.index - 300), m.index);
    let name = m[1];
    if (m[0].endsWith('(')) {
      from = bodyBraceAfter(skel, balancedRange(skel, from - 1)[1]);
      if (from === -1) continue;
    }
    name = name || (before.match(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::(?:[^=;]|=>)+)?=\s*$/) || [])[1];
    const to = skel[from] === '{' ? balancedRange(skel, from)[1] + 1 : expressionEnd(skel, from);
    let runs = !DEFERRING.test(before) || (work && !name && holdsTheWork(skel, from, to));
    if (runs && name) {
      straight = straight || unconditional(skel);
      const uses = new RegExp(`(?<![\\w$.])${esc(name)}(?![\\w$])`, 'g');
      runs = [...straight.matchAll(uses)].some(u => u.index >= to || u.index < m.index && !/\b(?:const|let|var)\s+$/.test(skel.slice(0, u.index)));
    }
    if (!runs) out = out.slice(0, from) + blank(out.slice(from, to)) + out.slice(to);
  }
  return out;
}

/**
 * { start, end } of the first database write that every request reaches, or null. Writes inside a
 * branch or an inner function are left out: whether they run before a later check is not known.
 */
export function firstWrite(skel) {
  if (!DB_WRITE.test(skel)) { DB_WRITE.lastIndex = 0; return null; }
  DB_WRITE.lastIndex = 0;
  // Inner functions first: a write in `if (session) save(() => ...)` is in neither view
  const inner = withoutInnerFunctions(skel);
  const straight = unconditional(skel);
  for (const m of inner.matchAll(DB_WRITE)) {
    if (m[1] && BOOKKEEPING.test(m[1])) continue;
    if (straight.slice(m.index, m.index + m[0].length) !== m[0]) continue; // in a branch
    // The arguments are evaluated first: create({ data: { userId: (await requireUser()).id } })
    return { start: m.index, end: expressionEnd(skel, m.index) };
  }
  return null;
}

/**
 * The part of a helper that runs before it can hand control back: up to the end of its first return.
 * `if (!cookie) return null; await verifyToken(cookie)` lets a request without a cookie through.
 * Returning early because the caller is known (if (session) return session.user; throw ...) is fine.
 */
function beforeFirstExit(skel, identities) {
  const known = new Set([...identityVariables(skel), ...identities]);
  for (const m of skel.matchAll(/\breturn\b/g)) {
    const cond = skel.slice(Math.max(0, m.index - 300), m.index).match(/\bif\s*\(([^!=]*)\)\s*\{?\s*$/);
    if (cond && (cond[1].match(/[A-Za-z_$][\w$]*/g) || []).some(id => known.has(id))) continue;
    return skel.slice(0, expressionEnd(skel, m.index));
  }
  return skel;
}

/**
 * The path "imports" in package.json gives a "#" specifier, relative to that package.json, or null.
 * As in Node.js, an exact key wins, then the pattern with the longest part before its "*". Only a single
 * "./" target is read: with conditions or fallbacks, which file runs depends on the environment.
 */
function importsTarget(imports, spec) {
  let best = null;
  for (const [key, target] of Object.entries(imports || {})) {
    const star = key.indexOf('*');
    if (star === -1) {
      if (key !== spec) continue;
      best = { target, matched: '' };
      break;
    }
    const tail = key.slice(star + 1);
    if (spec.length < key.length || !spec.startsWith(key.slice(0, star)) || !spec.endsWith(tail)) continue;
    if (best && (best.star > star || (best.star === star && best.length > key.length))) continue;
    best = { target, star, length: key.length, matched: spec.slice(star, spec.length - tail.length) };
  }
  if (typeof best?.target !== 'string' || !best.target.startsWith('./')) return null;
  return best.target.split('*').join(best.matched);
}

function createResolver(project, extraAuth) {
  const files = project?.filesByRel || new Map();
  const memo = new Map(); // file -> Map(name -> verdict)
  const importMemo = new Map();
  const packageMemo = new Map(); // package.json -> its "imports"

  const packageImports = (pkg) => {
    if (!packageMemo.has(pkg)) {
      let imports = null;
      try {
        imports = JSON.parse(readText(pkg))?.imports;
      } catch {
        // unreadable: its aliases are not followed
      }
      packageMemo.set(pkg, imports);
    }
    return packageMemo.get(pkg);
  };

  /** The project file an import specifier names: relative, through "@/" and "~/", or a "#" alias of package.json. */
  const resolveSpec = (from, spec) => {
    const dir = path.posix.dirname(relOf(from));
    let bases = [];
    if (spec.startsWith('.')) bases = [path.posix.normalize(path.posix.join(dir, spec))];
    else if (/^[@~]\//.test(spec)) {
      // The alias root is the project directory or its src/: look from the nearest directory up
      for (let d = dir; ; d = path.posix.dirname(d)) {
        const prefix = d === '.' ? '' : d + '/';
        bases.push(prefix + spec.slice(2), prefix + 'src/' + spec.slice(2));
        if (d === '.' || d === '/') break;
      }
    } else if (spec.startsWith('#')) {
      // Only the nearest package.json counts, even when it has no "imports"
      for (let d = dir; ; d = path.posix.dirname(d)) {
        const pkg = files.get(path.posix.join(d, 'package.json'));
        const target = pkg && importsTarget(packageImports(pkg), spec);
        if (target) bases = [path.posix.join(d, target)];
        if (pkg || d === '.' || d === '/') break;
      }
    }
    for (const base of bases) {
      // import './user.js' may name user.ts
      for (const b of [base, base.replace(/\.m?js$/, '')]) {
        for (const ext of EXTS) {
          const hit = files.get(b + ext);
          if (hit) return hit;
        }
      }
    }
    return null;
  };

  /** Imported names of a file: local name -> { file, exported (null: default, '*': namespace) }. */
  const importsOf = (file) => {
    if (importMemo.has(file)) return importMemo.get(file);
    const out = new Map();
    for (const m of getCode(file).matchAll(/\bimport\s+(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\*\s+as\s+([A-Za-z_$][\w$]*)|\{([^}]*)\})?\s*from\s*['"]([^'"]+)['"]/g)) {
      const target = resolveSpec(file, m[4]);
      if (!target) continue;
      if (m[1]) out.set(m[1], { file: target, exported: null });
      // import * as user from './user': user.whoami() names the whoami export of that file.
      // `import type * as user` is type-only and cannot be called, so it stays unprotected.
      if (m[2] && m[1] !== 'type') out.set(m[2], { file: target, exported: '*' });
      for (const part of (m[3] || '').split(',')) {
        const [orig, alias] = part.trim().split(/\s+as\s+/);
        if (orig) out.set((alias || orig).trim(), { file: target, exported: orig.trim() === 'default' ? null : orig.trim() });
      }
    }
    importMemo.set(file, out);
    return out;
  };

  /** Where a function is declared, following imports and barrel files: { file, from, to, async } or null. */
  const locate = (file, name, depth = 0) => {
    if (depth > 4) return null;
    // user.whoami(): only a namespace import makes the member a helper of another file
    const member = name?.match(/^([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)$/);
    if (member) {
      const imported = importsOf(file).get(member[1]);
      if (!imported || imported.exported !== '*') return null;
      return locate(imported.file, member[2] === 'default' ? null : member[2], depth + 1);
    }
    const skel = getSkeleton(file) || '';
    const own = findFunction(skel, name);
    if (own) return { file, ...own };
    if (name) {
      const imported = importsOf(file).get(name);
      if (imported) return locate(imported.file, imported.exported, depth + 1);
    } else {
      const id = (skel.match(/\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*(?:;|$)/m) || [])[1];
      return id ? locate(file, id, depth + 1) : null;
    }
    const code = getCode(file);
    // export { a as name }, export { name } from './user', export * from './user'
    for (const m of code.matchAll(/\bexport\s*\{([^}]*)\}(?:\s*from\s*['"]([^'"]+)['"])?/g)) {
      for (const part of m[1].split(',')) {
        const [orig, alias] = part.trim().split(/\s+as\s+/);
        if ((alias || orig) !== name || (!m[2] && orig === name)) continue;
        const target = m[2] ? resolveSpec(file, m[2]) : file;
        return target ? locate(target, orig === 'default' ? null : orig, depth + 1) : null;
      }
    }
    for (const m of code.matchAll(/\bexport\s*\*\s*from\s*['"]([^'"]+)['"]/g)) {
      const target = resolveSpec(file, m[1]);
      const hit = target ? locate(target, name, depth + 1) : null;
      if (hit) return hit;
    }
    return null;
  };

  /** { kind: 'throws' | 'responds' | 'answers', async, file } for the function `name` seen from `file`, or null. */
  const judge = (file, name, hops, given = null) => {
    // a parameter that stands for a function the caller passed in
    if (given?.has(name)) return judge(given.get(name).file, given.get(name).name, hops);
    if (!memo.has(file)) memo.set(file, new Map());
    const known = memo.get(file);
    const key = `${name}:${hops}`;
    if (known.has(key)) return known.get(key);
    known.set(key, null); // recursion
    const fn = locate(file, name);
    if (!fn) return null;
    const code = getCode(fn.file).slice(fn.from, fn.to + 1);
    let skel = unconditional(refusals(withoutDeferred(getSkeleton(fn.file).slice(fn.from, fn.to + 1)), code));
    // try { ... throw ... } catch { return null }: the error never reaches the caller
    const swallowed = swallowingTries(skel, THROWS);
    for (const [o, c] of swallowed) skel = skel.slice(0, o) + skel.slice(o, c).replace(new RegExp(THROWS.source, 'g'), blank) + skel.slice(c);
    const nested = hops > 1 ? calls(fn.file, skel, hops - 1, name, THROWS) : [];
    const identities = boundIdentities(skel, nested);
    const first = beforeFirstExit(skel, identities);
    let kind = null;
    if (nested.some(c => c.kind === 'throws' && c.start < first.length) || bodyEnforces(first, code, extraAuth, { stops: THROWS, identities, swallowed })) kind = 'throws';
    else if (bodyEnforces(skel, code, extraAuth, { stops: RESPONDS, identities }) || nested.some(c => c.kind === 'responds' && passesOn(skel, boundIdentities(skel, [c])))) kind = 'responds';
    else if (nested.length || identityVariables(skel).size || readsIdentity(skel)) kind = 'answers';
    const verdict = kind ? { kind, async: fn.async, file: fn.file } : null;
    known.set(key, verdict);
    return verdict;
  };

  /** return getServerSession(authOptions): the caller's session, not a lookup such as getUser(email). */
  const readsIdentity = (skel) => {
    for (const m of skel.matchAll(new RegExp(IDENTITY_CALL.source + '|\\bauth\\s*\\(', 'g'))) {
      const open = m.index + m[0].length - 1;
      if (!LOOKUP_ARGS.test(skel.slice(open + 1, balancedRange(skel, open)[1]))) return true;
    }
    return false;
  };

  /** Calls in a body to helpers that say something about the caller: [{ name, kind, file, start }]. */
  const calls = (file, skel, hops, self = null, stops = undefined, swallowed = null, given = null) => {
    const out = [];
    let tries = swallowed;
    let locals = null;
    for (const m of skel.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*\(/g)) {
      const name = m[1].replace(/\s+/g, '');
      if (name === self || NOT_A_CALLEE.test(name)) continue;
      const v = judge(file, name, hops, given);
      if (!v) continue;
      // const { whoami } = tools; whoami(): a local value, not the helper that is imported under this name
      if (importsOf(file).has(name.split('.')[0])) {
        locals = locals || localBindings(skel);
        if (locals.has(name.split('.')[0])) continue;
      }
      let kind = v.kind;
      if (kind === 'throws') {
        const close = balancedRange(skel, m.index + m[0].length - 1)[1];
        const after = skel.slice(close + 1, close + 200);
        // helper().catch(() => null), or a try whose catch carries on: the caller runs anyway
        if (/^\s*\.\s*catch\s*\(/.test(after)) kind = 'answers';
        tries = tries || swallowingTries(skel, stops);
        if (tries.some(([o, c]) => o < m.index && m.index < c)) kind = 'answers';
        // An async helper that is not awaited rejects after the caller has moved on
        const stmt = skel.slice(Math.max(skel.lastIndexOf(';', m.index), skel.lastIndexOf('{', m.index), skel.lastIndexOf('}', m.index)) + 1, m.index);
        if (v.async && !/\bawait\b|\breturn\b|=>/.test(stmt) && !/^\s*\.\s*then\s*\(/.test(after) && stmt.trim() !== '') kind = 'answers';
        if (v.async && stmt.trim() === '' && skel.slice(0, m.index).trim() !== '') kind = 'answers';
        // opts.user ?? await helper(), flag && await helper(): it may not run
        if (/&&|\|\||\?(?!\.)/.test(stmt)) kind = 'answers';
      }
      out.push({ name, kind, file: v.file, start: m.index });
    }
    return out;
  };

  /** const denied = await requireStaff(); if (denied) return denied; also with `instanceof Response` and statements before the return. */
  const passesOn = (skel, ids) => ids.some(id => new RegExp(`\\bif\\s*\\(\\s*${esc(id)}(?:\\s+instanceof\\s+[\\w$]+)?\\s*\\)\\s*(?:\\{[^{}]*?)?\\breturn\\s+${esc(id)}(?![\\w$])`).test(skel));

  /** Names a body declares itself. */
  const localBindings = (skel) => {
    const out = new Set();
    for (const m of skel.matchAll(/\b(?:const|let|var)\s+(\{[^=;]*\}|\[[^=;]*\]|[A-Za-z_$][\w$]*)/g)) {
      for (const name of patternBindings(m[1])) out.add(name);
    }
    return out;
  };

  /** Variables a body fills from those helpers: const user = await me(); const { user } = await me(). */
  const boundIdentities = (skel, found) => {
    const names = new Set(found.map(c => c.name));
    const out = [];
    if (!names.size) return out;
    for (const m of skel.matchAll(/\b(?:const|let|var)\s+(\{[^=;]*\}|[A-Za-z_$][\w$]*)(?:\s*:\s*[^=;\n]+?)?\s*=(?![=>])\s*(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*\(/g)) {
      m[2] = m[2].replace(/\s+/g, '');
      if (names.has(m[2])) out.push(...patternBindings(m[1]));
    }
    return out;
  };

  /**
   * The helper whose check protects a body: "currentUserId()" or "currentUserId() (lib/user.ts)".
   * null when the body calls none, or calls one and ignores its answer.
   */
  const check = (file, body, code, options = {}) => {
    const skel = withoutDeferred(body, { work: true });
    const found = calls(file, unconditional(skel), MAX_HOPS, null, undefined, options.swallowed, options.given);
    if (!found.length) return null;
    const label = (c) => `${c.name}()` + (c.file === file ? '' : ` (${relOf(c.file)})`);
    const throwing = found.find(c => c.kind === 'throws');
    if (throwing) return label(throwing);
    for (const c of found) {
      const ids = boundIdentities(skel, [c]);
      if (!ids.length) continue;
      if (bodyEnforces(skel, code, extraAuth, { ...options, identities: ids })) return label(c);
      if (c.kind === 'responds' && passesOn(skel, ids)) return label(c);
    }
    return null;
  };

  /**
   * Whether a caller without a session can reach `at`, a use of the handler in a wrapper:
   * 'checked' - every way there has turned that caller away
   * 'partly'  - the caller is looked at and some requests are turned away, but not provably those
   * 'open'    - nothing on the way looks at the caller
   */
  const reach = (file, skel, code, at, given) => {
    const path = pathTo(skel, code, at);
    const { around } = path;
    // requireUser(); without await: the handler runs before it rejects
    const awaited = path.before.replace(/(^|[;{}\n])([ \t]*(?:void\s+)?)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)?)(?=\s*\([^;\n]*\)\s*(?:;|\n|$))/g,
      (all, start, space, name) => locate(file, name)?.async ? start + blank(space + name) : all);
    const before = forEveryone(awaited, identityVariables(awaited));
    const swallowed = swallowingTries(skel).filter(([o, c]) => !(o < at && at < c));
    const seen = calls(file, before, MAX_HOPS, null, undefined, swallowed, given);
    const ids = new Set([...identityVariables(before), ...boundIdentities(before, seen.filter(c => c.kind === 'answers'))]);
    // if (session) return handler(req), and the else branch of if (!session)
    for (const { cond, negated } of around) {
      const m = skel.slice(cond[0] + 1, cond[1]).trim().match(negated ? /^!\s*([A-Za-z_$][\w$]*)[\w$?.]*$/ : /^([A-Za-z_$][\w$]*)[\w$?.]*$/);
      if (m && ids.has(m[1])) return 'checked';
    }
    // return session ? handler(req) : unauthorized()
    const choice = before.match(/(!\s*)?(?<![\w$.])([A-Za-z_$][\w$]*)[\w$.]*(?:\?\.[\w$.]+)*\s*\?(?!\.)\s*(?:await\s+)?$/);
    if (choice && !choice[1] && ids.has(choice[2]) && !/&&|\|\|/.test(before.slice(before.lastIndexOf('\n', choice.index) + 1, choice.index))) return 'checked';
    if (bodyEnforces(before, code.slice(0, at), extraAuth, { swallowed, identities: [...ids] }) || check(file, before, code.slice(0, at), { swallowed, given })) return 'checked';
    let raw = skel.slice(0, at).replace(/\breturn\b[^;{}]*$/, blank); // the return of the handler itself
    // if (session) throw new Error('Already signed in'): turns away the others
    for (const m of raw.matchAll(/\bif\s*\(\s*([A-Za-z_$][\w$]*)[\w$?.]*\s*\)\s*/g)) {
      if (!ids.has(m[1])) continue;
      const k = m.index + m[0].length;
      const end = raw[k] === '{' ? rangeOf(raw, k)[1] + 1 : expressionEnd(raw, k);
      raw = raw.slice(0, m.index) + blank(raw.slice(m.index, end)) + raw.slice(end);
    }
    const first = Math.min(...calls(file, raw, MAX_HOPS, null, undefined, null, given).map(c => c.start), firstIdentity(raw));
    return first < Infinity && /\bif\s*\([\s\S]*?\b(?:return|throw)\b/.test(raw.slice(first)) ? 'partly' : 'open';
  };

  const firstIdentity = (skel) => {
    for (const m of skel.matchAll(new RegExp(IDENTITY_CALL.source + '|\\bauth\\s*\\(', 'g'))) {
      const open = m.index + m[0].length - 1;
      if (!LOOKUP_ARGS.test(skel.slice(open + 1, balancedRange(skel, open)[1]))) return m.index;
    }
    return Infinity;
  };

  const worst = (states) => !states.length ? 'open' : states.every(s => s === 'checked') ? 'checked' : states.some(s => s !== 'open') ? 'partly' : 'open';

  /**
   * What the function `callee` does before it runs the function it is given as argument `index` (or as
   * property `key` of that argument). `args`: names of functions passed next to it, by argument index;
   * `texts`: indexes of the arguments that are string literals.
   */
  const guards = (file, callee, index, key, args, hops, texts = []) => {
    if (hops <= 0) return 'open';
    const fn = locate(file, callee);
    if (!fn?.params) return 'open';
    const id = `wrap:${callee}:${index}:${key}:${[...args].map(([i, a]) => i + a.name + relOf(a.file)).join()}:${texts}:${hops}`;
    if (!memo.has(file)) memo.set(file, new Map());
    const known = memo.get(file);
    if (known.has(id)) return known.get(id);
    known.set(id, 'open'); // recursion
    const whole = getSkeleton(fn.file);
    const params = listRanges(whole, fn.params[0] + 1, fn.params[1]).map(([a, b]) => whole.slice(a, b).trim());
    let skel = whole.slice(fn.from, fn.to + 1);
    const code = getCode(fn.file).slice(fn.from, fn.to + 1);
    const given = new Map();
    for (const [i, target] of args) {
      const name = (params[i]?.match(/^([A-Za-z_$][\w$]*)/) || [])[1];
      if (!name || !judge(target.file, target.name, MAX_HOPS)) continue;
      given.set(name, target);
      // if (before) { ... }: it was passed, so the branch runs
      skel = skel.replace(new RegExp(`\\bif\\s*\\(\\s*${esc(name)}\\s*\\)`, 'g'), blank);
    }
    // withTeam('posts/create', handler): if (typeof scopeOrHandler === 'string') { ...; return ...; } is where it ends
    let end = Infinity;
    for (const i of texts) {
      const name = (params[i]?.match(/^([A-Za-z_$][\w$]*)/) || [])[1];
      const m = name ? new RegExp(`\\bif\\s*\\(\\s*typeof\\s+${esc(name)}\\s*===?\\s*(['"])string\\1\\s*\\)\\s*(\\{|return\\b)`).exec(code) : null;
      if (!m || pathTo(skel, code, m.index).around.length) continue;
      const at = m.index + m[0].length - m[2].length;
      const to = m[2] === '{' ? rangeOf(skel, at)[1] : expressionEnd(skel, at);
      if (m[2] !== '{' || /(?:^|[;{}\n])\s*return\b[^;{}]*;?\s*$/.test(skel.slice(at + 1, to))) end = Math.min(end, to);
    }
    const names = new Set();
    const param = params[index] || '';
    const own = (param.match(/^([A-Za-z_$][\w$]*)/) || [])[1];
    if (key === null) { if (own) names.add(own); }
    else if (param[0] === '{') names.add(boundName(param, key));
    else if (own) {
      names.add(`${own}.${key}`);
      for (const m of skel.matchAll(new RegExp(`\\b(?:const|let|var)\\s+(\\{[^;]*?\\})\\s*=\\s*${esc(own)}\\s*(?:;|\\n)`, 'g'))) names.add(boundName(m[1], key));
    }
    names.delete(null);
    const states = [];
    for (const name of names) {
      // if (typeof scopeOrHandler === 'string') return run(handler, scopeOrHandler): there it is not the handler
      const notFunction = new RegExp(`^\\(\\s*typeof\\s+${esc(name)}\\s*===?\\s*['"](?:string|number|boolean)['"]\\s*\\)$`);
      for (const use of usesOf(skel, name)) {
        if (use.at > end) continue;
        if (pathTo(skel, code, use.at).around.some(({ cond, negated }) => !negated && notFunction.test(code.slice(cond[0], cond[1] + 1)))) continue;
        const here = reach(fn.file, skel, code, use.at, given);
        if (here === 'checked' || use.call) { states.push(here); continue; }
        const passed = new Map();
        listRanges(skel, use.open + 1, rangeOf(skel, use.open)[1]).forEach(([a, b], i) => {
          const arg = skel.slice(a, b).trim();
          if (i !== use.index && /^[A-Za-z_$][\w$]*$/.test(arg) && arg !== 'undefined') passed.set(i, given.get(arg) || { file: fn.file, name: arg });
        });
        const there = locate(fn.file, use.callee) ? guards(fn.file, use.callee, use.index, use.key, passed, hops - 1) : 'open';
        states.push(there === 'open' ? here : there);
      }
    }
    const verdict = worst(states);
    known.set(id, verdict);
    return verdict;
  };

  /**
   * A handler made by functions of the project: withTeam(async (req) => { ... }), withLog(withTeam(handler)),
   * withTeam({ handler: async () => { ... } }), memberClient.schema(x).action(async () => { ... }).
   * { checked, label } naming the function that looks at the caller, or null when none does.
   * `skel` / `code`: the expression, from the start of the statement's value.
   */
  const wrapper = (file, skel, code) => {
    const head = skel.match(/^\s*(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*(?:<[^()]*>\s*)?\(/);
    const named = (state, name, at) => state === 'open' ? null : { checked: state === 'checked', label: name + (at && at !== file ? ` (${relOf(at)})` : '') };
    if (head) {
      const callee = head[1].replace(/\s+/g, '');
      const fn = locate(file, callee);
      if (fn) {
        const args = listRanges(skel, head[0].length, rangeOf(skel, head[0].length - 1)[1]);
        const functions = new Map();
        let index = -1;
        let key = null;
        let inner = null;
        args.forEach(([a, b], i) => {
          const arg = skel.slice(a, b);
          if (/^\s*(?:async\b\s*)?(?:function\b|(?:<[^()]*>\s*)?\([\s\S]*?\)\s*(?::[^=]*)?=>|[A-Za-z_$][\w$]*\s*=>)/.test(arg)) index = i;
          else if (/^\s*[A-Za-z_$][\w$]*\s*$/.test(arg)) { if (locate(file, arg.trim())) functions.set(i, { file, name: arg.trim() }); }
          else if (/^\s*\{/.test(arg) && index === -1) {
            for (const [x, y] of listRanges(arg, arg.indexOf('{') + 1, arg.lastIndexOf('}'))) {
              const prop = arg.slice(x, y).match(/^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*(?:async\b|function\b|\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?::[^=]*)?=>|[A-Za-z_$][\w$]*\s*=>)|\()/);
              if (prop && (key === null || /^(?:handler|handle|action|run|resolver?|fn|callback)$/.test(prop[1]))) { index = i; key = prop[1]; }
            }
          } else if (/^\s*[A-Za-z_$][\w$.]*\s*(?:<[^()]*>\s*)?\(/.test(arg) && !inner) {
            inner = { i, verdict: wrapper(file, arg, code.slice(a, b)) };
          }
        });
        // withTeam(createPost): the last function passed by name is the handler
        if (index === -1 && inner) index = inner.i;
        if (index === -1 && functions.size) { index = [...functions.keys()].pop(); functions.delete(index); }
        if (index === -1) return null;
        const texts = args.flatMap(([a, b], i) => /^\s*(['"`])[^'"`]*\1\s*$/.test(skel.slice(a, b)) ? [i] : []);
        let state = guards(file, callee, index, key, functions, MAX_HOPS + 1, texts);
        // withTeam(handler, { auth: "none" }): the options, without the handler's own code
        if (state === 'checked' && OPTS_OUT.test(args.filter((_, i) => i !== index || key !== null).map(([a, b]) => optionsText(skel.slice(a, b), code.slice(a, b))).join())) state = 'partly';
        if (state !== 'checked' && inner?.verdict?.checked) return inner.verdict;
        return named(state, callee + '()', fn.file) || inner?.verdict || null;
      }
    }
    const chain = skel.match(/^\s*([A-Za-z_$][\w$]*)\s*\./);
    if (!chain || !/\.\s*(?:action|stateAction|handler|mutation|query)\s*(?:<[^()]*>\s*)?\(/.test(skel)) return null;
    const uses = middlewareState(file, skel, code);
    if (uses !== 'open') return named(uses, `${chain[1]}.use()`, file);
    const client = clientState(file, chain[1], MAX_HOPS + 1);
    return client ? named(client.state, chain[1], client.file) : null;
  };

  /** State of the .use(async ({ next }) => { ... }) middleware in a client expression. */
  const middlewareState = (file, skel, code) => {
    let best = 'open';
    for (const m of skel.matchAll(/\.\s*use\s*(?:<[^()]*>\s*)?\(\s*/g)) {
      const at = m.index + m[0].length;
      const inline = skel.slice(at).match(new RegExp(`^(async\\s*)?(?:(function\\s*[\\w$]*\\s*)?${TYPE_PARAMS}\\(|([A-Za-z_$][\\w$]*)\\s*=>\\s*)`));
      let fn = inline ? functionFrom(skel, at + inline[0].length, { async: Boolean(inline[1]), keyword: Boolean(inline[2]), single: inline[3] }) : null;
      let where = { file, skel, code };
      if (!fn) {
        const name = (skel.slice(at).match(/^([A-Za-z_$][\w$]*)\s*[,)]/) || [])[1];
        fn = name ? locate(file, name) : null;
        if (fn) where = { file: fn.file, skel: getSkeleton(fn.file), code: getCode(fn.file) };
      }
      if (!fn) continue;
      const param = where.skel.slice(fn.params[0] + 1, fn.params[1]).trim();
      const next = param[0] === '{' ? boundName(param, 'next') : param.match(/^[A-Za-z_$][\w$]*/) ? `${param.match(/^[A-Za-z_$][\w$]*/)[0]}.next` : null;
      if (!next) continue;
      const body = where.skel.slice(fn.from, fn.to + 1);
      const text = where.code.slice(fn.from, fn.to + 1);
      const state = worst(usesOf(body, next).map(u => reach(where.file, body, text, u.at, null)));
      if (state === 'checked') return state;
      if (state === 'partly') best = state;
    }
    return best;
  };

  /** { state, file } of a client declared as const memberClient = base.use(...), following the client it extends. */
  const clientState = (file, name, hops) => {
    if (hops <= 0) return null;
    const skel = getSkeleton(file) || '';
    const decl = new RegExp(`\\b(?:const|let|var)\\s+${esc(name)}\\s*(?::[^=;]+)?=\\s*`).exec(skel);
    if (!decl) {
      const imported = importsOf(file).get(name);
      return imported?.exported && imported.exported !== '*' ? clientState(imported.file, imported.exported, hops - 1) : null;
    }
    const from = decl.index + decl[0].length;
    const end = expressionEnd(skel, from);
    const state = middlewareState(file, skel.slice(from, end), getCode(file).slice(from, end));
    if (state === 'checked') return { state, file };
    const base = (skel.slice(from, end).match(/^([A-Za-z_$][\w$]*)\s*(?:\.|$)/) || [])[1];
    const parent = base ? clientState(file, base, hops - 1) : null;
    return parent && parent.state !== 'open' ? parent : { state, file };
  };

  return { check, wrapper };
}

// Options that switch a wrapper's check off for one route
const OPTS_OUT = /\bauth\w*\s*:\s*(?:false|['"](?:none|public|optional)['"])|\b(?:optional|public|allow_?(?:anonymous|public|guests?)|skip_?auth)\w*\s*:\s*true|\brequire\w*\s*:\s*false/i;
/** The code of an argument without the functions written in it. */
function optionsText(skel, code) {
  const kept = withoutInnerFunctions(skel);
  let out = '';
  for (let i = 0; i < code.length; i++) out += kept[i] === ' ' && skel[i] !== ' ' ? ' ' : code[i];
  return out;
}

const resolvers = new WeakMap();
/** One resolver per scan, so a helper shared by many routes is judged once. */
export function helperAuth(project, extraAuth = null) {
  if (!project) return createResolver(null, extraAuth);
  if (!resolvers.has(project)) resolvers.set(project, createResolver(project, extraAuth));
  return resolvers.get(project);
}
