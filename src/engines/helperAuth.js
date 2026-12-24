import path from 'path';
import { readText, getCode, getSkeleton, balancedRange, bodyBraceAfter } from '../utils/fileContext.js';
import { bodyEnforces, identityVariables, patternBindings, swallowingTries, IDENTITY_CALL, LOOKUP_ARGS } from './authContext.js';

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

/** { from, to, async } of the function declared under `name` (null: the default export), or null. */
function findFunction(skel, name) {
  const fn = name
    ? new RegExp(`\\b(async\\s+)?function\\s+${esc(name)}\\s*(?:<[^(]*>)?\\(`).exec(skel)
    : /\bexport\s+default\s+(async\s+)?function\s*[\w$]*\s*\(/.exec(skel);
  if (fn) {
    const [, close] = balancedRange(skel, fn.index + fn[0].length - 1);
    const brace = bodyBraceAfter(skel, close);
    if (brace === -1) return null;
    const [from, to] = balancedRange(skel, brace);
    return { from, to, async: Boolean(fn[1]) };
  }
  // const name = async () => {}, const name = cache(async () => {}), export default cache(async () => {})
  const start = name ? `\\b(?:const|let|var)\\s+${esc(name)}\\s*(?::[^=;]+)?=\\s*` : '\\bexport\\s+default\\s+';
  const decl = new RegExp(`${start}(?:(?:React\\s*\\.\\s*)?cache\\s*(?:<[^(]*>)?\\(\\s*)?(async\\s*)?(function\\s*[\\w$]*\\s*)?\\(`).exec(skel);
  if (!decl) return null;
  const [, close] = balancedRange(skel, decl.index + decl[0].length - 1);
  if (decl[2]) {
    const brace = bodyBraceAfter(skel, close);
    if (brace === -1) return null;
    const [from, to] = balancedRange(skel, brace);
    return { from, to, async: Boolean(decl[1]) };
  }
  const arrow = skel.slice(close + 1, close + 300).match(/^\s*(?::[^;]*?)?=>\s*/);
  if (!arrow) return null;
  const at = close + 1 + arrow[0].length;
  const [from, to] = skel[at] === '{' ? balancedRange(skel, at) : [at, expressionEnd(skel, at) - 1];
  return { from, to, async: Boolean(decl[1]) };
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

// A database write: db.post.create(...), prisma.user.update(...), db.insert(posts), supabase.from('posts').delete()
const DB_WRITE = /(?<![\w$.])(?:db|prisma|database|\w*Prisma|prismaClient|drizzle)(?:\s*\.\s*([\w$]+))?\s*\.\s*(?:create|createMany|createManyAndReturn|update|updateMany|upsert|delete|deleteMany|insert|insertOne|insertMany|updateOne|deleteOne)\s*\(|\.\s*from\s*\([^()]*\)\s*\.\s*(?:insert|update|upsert|delete)\s*\(/g;
// Bookkeeping that may come before the check: audit and rate-limit rows, expired sessions
const BOOKKEEPING = /log|audit|attempt|rate|limit|metric|event|analytic|session|token|visit/i;

/** Blanks the bodies of functions declared inside a body: they run when called, not where they are written. */
function withoutInnerFunctions(skel) {
  let out = skel;
  for (const m of skel.matchAll(/=>\s*|\bfunction\b[^({]*\(/g)) {
    let from = m.index + m[0].length;
    if (m[0].endsWith('(')) {
      from = bodyBraceAfter(skel, balancedRange(skel, from - 1)[1]);
      if (from === -1) continue;
    }
    const to = skel[from] === '{' ? balancedRange(skel, from)[1] + 1 : expressionEnd(skel, from);
    out = out.slice(0, from) + blank(out.slice(from, to)) + out.slice(to);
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
  const judge = (file, name, hops) => {
    if (!memo.has(file)) memo.set(file, new Map());
    const known = memo.get(file);
    const key = `${name}:${hops}`;
    if (known.has(key)) return known.get(key);
    known.set(key, null); // recursion
    const fn = locate(file, name);
    if (!fn) return null;
    let skel = unconditional(withoutDeferred(getSkeleton(fn.file).slice(fn.from, fn.to + 1)));
    // try { ... throw ... } catch { return null }: the error never reaches the caller
    const swallowed = swallowingTries(skel, THROWS);
    for (const [o, c] of swallowed) skel = skel.slice(0, o) + skel.slice(o, c).replace(new RegExp(THROWS.source, 'g'), blank) + skel.slice(c);
    const code = getCode(fn.file).slice(fn.from, fn.to + 1);
    const nested = hops > 1 ? calls(fn.file, skel, hops - 1, name, THROWS) : [];
    const identities = boundIdentities(skel, nested);
    const first = beforeFirstExit(skel, identities);
    let kind = null;
    if (nested.some(c => c.kind === 'throws' && c.start < first.length) || bodyEnforces(first, code, extraAuth, { stops: THROWS, identities, swallowed })) kind = 'throws';
    else if (bodyEnforces(skel, code, extraAuth, { stops: RESPONDS, identities })) kind = 'responds';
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
  const calls = (file, skel, hops, self = null, stops = undefined, swallowed = null) => {
    const out = [];
    let tries = swallowed;
    let locals = null;
    for (const m of skel.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?)\s*\(/g)) {
      const name = m[1].replace(/\s+/g, '');
      if (name === self || NOT_A_CALLEE.test(name)) continue;
      const v = judge(file, name, hops);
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
    const found = calls(file, unconditional(skel), MAX_HOPS, null, undefined, options.swallowed);
    if (!found.length) return null;
    const label = (c) => `${c.name}()` + (c.file === file ? '' : ` (${relOf(c.file)})`);
    const throwing = found.find(c => c.kind === 'throws');
    if (throwing) return label(throwing);
    for (const c of found) {
      const ids = boundIdentities(skel, [c]);
      if (!ids.length) continue;
      if (bodyEnforces(skel, code, extraAuth, { ...options, identities: ids })) return label(c);
      // const denied = await requireStaff(); if (denied) return denied;
      if (c.kind === 'responds' && ids.some(id => new RegExp(`\\bif\\s*\\(\\s*${esc(id)}(?:\\s+instanceof\\s+[\\w$]+)?\\s*\\)\\s*\\{?\\s*return\\s+${esc(id)}(?![\\w$])`).test(skel))) return label(c);
    }
    return null;
  };

  return { check };
}

const resolvers = new WeakMap();
/** One resolver per scan, so a helper shared by many routes is judged once. */
export function helperAuth(project, extraAuth = null) {
  if (!project) return createResolver(null, extraAuth);
  if (!resolvers.has(project)) resolvers.set(project, createResolver(project, extraAuth));
  return resolvers.get(project);
}
