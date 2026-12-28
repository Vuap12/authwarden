import path from 'path';
import { readText, getCode, getSkeleton, getLines, isTestPath, lineAt, balancedRange } from '../utils/fileContext.js';
import { pyFunctionBody } from './authContext.js';
import { ADMIN_ROUTE_PATTERNS, MUTATING_METHODS, isPublicByDesign } from './apiAuthScanner.js';

/**
 * Django / Django REST Framework route support (first version, issue #4).
 *
 * Routes are declared away from the views they serve, so this engine runs once
 * per scan like the Connexion engine: it reads every `urlpatterns` list,
 * follows `include()` prefixes into other URL confs, resolves each view
 * reference to the function or class it names, and judges that view by the
 * guard that is shown to apply to it:
 *
 *   - function views: @login_required / @permission_required (also as a
 *     wrapper in the URL conf), a rejecting `request.user` check in the body,
 *     and DRF's @api_view with @permission_classes or the settings default;
 *   - class-based views: LoginRequiredMixin / PermissionRequiredMixin in an
 *     order where their dispatch actually runs, @method_decorator on
 *     dispatch, and DRF `permission_classes` (the class attribute, inherited
 *     from a project base class, or DEFAULT_PERMISSION_CLASSES in settings);
 *   - LoginRequiredMiddleware in settings, unless the view opts out with
 *     @login_not_required.
 *
 * Anything that cannot be resolved — a view that is not found, an include
 * target that is missing, a custom permission class, DRF settings that are
 * absent or unclear — is `unknown`, never `protected`. Decisions are made on
 * the skeleton view, so a guard named in a comment or a string never counts.
 */

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const relOf = (file) => file.relative.replace(/\\/g, '/');
const indentOf = (line) => (line.match(/^[ \t]*/) || [''])[0].length;

/** Top-level comma-separated ranges inside [from, to) of a skeleton string. */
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

/** The string literal an argument is, or null when it is not a plain literal. */
function stringLiteral(codeArg) {
  const m = codeArg.trim().match(/^[rRbBuUfF]*('''|"""|'|")([\s\S]*)\1$/);
  if (!m || /[fF]/.test(codeArg.trim().slice(0, codeArg.trim().indexOf(m[1])))) return null;
  return m[2].replace(/\\(.)/g, '$1');
}

/** String literals inside a code fragment, in order. */
const stringLiterals = (code) => [...code.matchAll(/[rRbBuU]*('''|"""|'|")([\s\S]*?)\1/g)].map(m => m[2]);

/** Join a URL prefix and a route into one inventory path, keeping converters as written. */
function joinPath(prefix, route) {
  const joined = ((prefix || '') + '/' + (route || '')).replace(/\/{2,}/g, '/');
  return joined.startsWith('/') ? joined : '/' + joined;
}

/** A re_path() pattern as an inventory path: anchors dropped, named groups as <name>. */
function regexPath(pattern) {
  return pattern
    .replace(/^\^/, '').replace(/\$$/, '')
    .replace(/\(\?P<(\w+)>[^)]*\)/g, '<$1>')
    .replace(/\(\?:([^)]*)\)/g, '$1')
    .replace(/\\\//g, '/');
}

export function scanDjango(files, ctx = {}) {
  const findings = [];
  const pyFiles = files.filter(f => f.ext === '.py' && !isTestPath(f.relative));
  const isDjango = pyFiles.some(f => /^\s*(?:from|import)\s+(?:django|rest_framework)\b/m.test(readText(f) || '') ||
    /^\s*urlpatterns\s*\+?=/m.test(getSkeleton(f) || ''));
  if (!isDjango) return findings;

  const byRel = new Map(pyFiles.map(f => [relOf(f), f]));
  const pyRels = [...byRel.keys()];
  const extraAuth = ctx.project?.extraAuth || null;
  const infos = new Map();

  /** Project file a dotted module name refers to, relative to fromRel for leading dots. */
  const resolveModule = (dotted, fromRel) => {
    const name = String(dotted || '');
    const dots = (name.match(/^\.*/) || [''])[0].length;
    if (dots > 0) {
      let dir = path.posix.dirname(fromRel);
      for (let i = 1; i < dots; i++) dir = path.posix.dirname(dir);
      const rest = name.slice(dots).replace(/\./g, '/');
      const base = (dir === '.' ? '' : dir + '/') + rest;
      return [base + '.py', (base ? base.replace(/\/$/, '') + '/' : '') + '__init__.py']
        .map(c => c.replace(/^\//, '')).find(c => byRel.has(c)) || null;
    }
    const p = name.replace(/\./g, '/');
    if (!p) return null;
    return pyRels.find(r => r === p + '.py' || r === p + '/__init__.py') ||
      pyRels.find(r => r.endsWith('/' + p + '.py') || r.endsWith('/' + p + '/__init__.py')) || null;
  };

  /** Decorators directly above the def/class at lineIdx, as { expr, argsCode, argsSkel }. */
  const decoratorsAbove = (info, lineIdx, indent) => {
    const units = [];
    let i = lineIdx - 1;
    while (i >= 0) {
      const skelLine = info.skeletonLines[i];
      if (!skelLine.trim()) { i--; continue; }
      if (indentOf(skelLine) !== indent) break;
      // A statement at the same indent that is not a decorator (the previous
      // def/class) ends the search; only a decorator's closing line may sit
      // at this indent without starting with @.
      if (!/^\s*@/.test(skelLine) && !/^\s*[)\]},]/.test(skelLine)) break;
      // A decorator may span lines: walk up to the line that opens it.
      let start = i;
      let text = skelLine;
      while (!/^\s*@/.test(text) && start > 0 && indentOf(info.skeletonLines[start - 1]) >= indent) {
        start--;
        text = info.skeletonLines[start] + '\n' + text;
        if (/^\s*@/.test(info.skeletonLines[start])) break;
      }
      if (!/^\s*@/.test(info.skeletonLines[start])) break;
      const from = info.lineOffsets[start];
      const to = info.lineOffsets[i] + info.codeLines[i].length;
      units.unshift({ code: info.code.slice(from, to).trim(), skel: info.skeleton.slice(from, to).trim(), index: from });
      i = start - 1;
    }
    return units.map(u => {
      const m = u.skel.match(/^@([\w.]+)\s*(\()?/);
      if (!m) return { name: '', expr: u.skel.slice(1), argsCode: '', argsSkel: '', index: u.index };
      let argsCode = '';
      let argsSkel = '';
      if (m[2]) {
        const open = u.skel.indexOf('(', m[0].length - 1);
        const [, close] = balancedRange(u.skel, open, u.skel.length);
        argsSkel = u.skel.slice(open + 1, close);
        argsCode = u.code.slice(open + 1, close);
      }
      return { name: m[1], expr: u.skel.slice(1), argsCode, argsSkel, index: u.index };
    });
  };

  /** Parsed view of one Python file: imports, functions, classes, urlpatterns. */
  const infoOf = (rel) => {
    if (infos.has(rel)) return infos.get(rel);
    const file = byRel.get(rel);
    if (!file) return null;
    const code = getCode(file);
    const skeleton = getSkeleton(file);
    const info = {
      file, rel, code, skeleton,
      lines: getLines(file),
      codeLines: code.split('\n'),
      skeletonLines: skeleton.split('\n'),
      imports: new Map(), functions: new Map(), classes: new Map(),
      urlLists: new Map(), // variable name -> entries of a list literal assigned to it
      urlpatterns: null, // entries of the urlpatterns list, or null when there is none
      dynamicUrlpatterns: false
    };
    info.lineOffsets = [];
    let offset = 0;
    for (const line of info.codeLines) { info.lineOffsets.push(offset); offset += line.length + 1; }
    infos.set(rel, info);

    // Imports: local name -> { moduleDotted, moduleRel, submoduleRel, orig }
    for (const m of skeleton.matchAll(/^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\(|[^\n]+)/gm)) {
      let namesText = m[2];
      if (namesText === '(') {
        const open = m.index + m[0].length - 1;
        const [, close] = balancedRange(skeleton, open, skeleton.length);
        namesText = skeleton.slice(open + 1, close);
      }
      for (const part of namesText.split(',')) {
        const [orig, alias] = part.trim().split(/\s+as\s+/);
        if (!orig || orig === '*') continue;
        const subDotted = m[1] === '.' ? '.' + orig : m[1] + '.' + orig;
        info.imports.set(alias || orig, {
          moduleDotted: m[1], moduleRel: resolveModule(m[1], rel),
          submoduleRel: resolveModule(subDotted, rel), orig
        });
      }
    }
    for (const m of skeleton.matchAll(/^[ \t]*import[ \t]+([^\n]+)/gm)) {
      for (const part of m[1].split(',')) {
        const [dotted, alias] = part.trim().split(/\s+as\s+/);
        if (!/^[\w.]+$/.test(dotted || '')) continue;
        const local = alias || dotted.split('.')[0];
        const bound = alias ? dotted : dotted.split('.')[0];
        info.imports.set(local, {
          moduleDotted: bound, moduleRel: resolveModule(bound, rel), submoduleRel: null, orig: null
        });
      }
    }

    // Functions and classes, with their decorators
    info.skeletonLines.forEach((line, lineIdx) => {
      const def = line.match(/^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(/);
      const cls = line.match(/^([ \t]*)class[ \t]+(\w+)[ \t]*(\(|:)/);
      const hit = def || cls;
      if (!hit) return;
      const indent = hit[1].length;
      const index = info.lineOffsets[lineIdx] + indent;
      const decorators = decoratorsAbove(info, lineIdx, indent);
      const bodyCode = pyFunctionBody(code, index);
      const bodySkel = pyFunctionBody(skeleton, index);
      if (def) {
        if (!info.functions.has(def[2])) {
          info.functions.set(def[2], { kind: 'function', name: def[2], rel, index, indent, decorators, bodyCode, bodySkel });
        }
      } else if (!info.classes.has(cls[2])) {
        let bases = [];
        if (cls[3] === '(') {
          const open = skeleton.indexOf('(', index);
          const [, close] = balancedRange(skeleton, open, skeleton.length);
          bases = splitRanges(skeleton, open + 1, close)
            .map(([s, e]) => skeleton.slice(s, e).trim())
            .filter(b => b && !/^\w+\s*=/.test(b)); // metaclass=... is not a base
        }
        info.classes.set(cls[2], { kind: 'class', name: cls[2], rel, index, indent, bases, decorators, bodyCode, bodySkel });
      }
    });

    // List literals assigned to a name, so urlpatterns can reference them
    for (const m of skeleton.matchAll(/^[ \t]*(\w+)[ \t]*(\+?=)[ \t]*\[/gm)) {
      const open = m.index + m[0].length - 1;
      const [, close] = balancedRange(skeleton, open, skeleton.length);
      const entries = splitRanges(skeleton, open + 1, close).map(([s, e]) => ({ start: s, end: e }));
      const looksLikeUrls = entries.some(({ start, end }) => /\b(?:path|re_path|url|include)\s*\(/.test(skeleton.slice(start, end)));
      if (m[1] === 'urlpatterns') {
        info.urlpatterns = [...(info.urlpatterns || []), ...entries];
      } else if (looksLikeUrls) {
        info.urlLists.set(m[1], [...(info.urlLists.get(m[1]) || []), ...entries]);
      }
    }
    if (/\burlpatterns\s*\+?=(?!\s*\[)/.test(skeleton)) info.dynamicUrlpatterns = true;
    return info;
  };

  // ── Settings: DRF default permissions, LoginRequiredMiddleware, ROOT_URLCONF ──
  const settings = { permissionDefaults: [], loginMiddleware: [], rootUrlconf: null };
  for (const rel of pyRels) {
    const info = infoOf(rel);
    const rf = /\bREST_FRAMEWORK\s*=\s*\{/.exec(info.skeleton);
    if (rf) {
      const open = rf.index + rf[0].length - 1;
      const [, close] = balancedRange(info.skeleton, open, info.skeleton.length);
      const dictSkel = info.code.slice(open, close + 1);
      const key = /\bDEFAULT_PERMISSION_CLASSES\b['\"]?\s*:/.exec(dictSkel);
      if (key) {
        const rest = dictSkel.slice(key.index + key[0].length);
        const list = rest.match(/^\s*([[(])/);
        if (list) {
          const listOpen = open + key.index + key[0].length + rest.indexOf(list[1]);
          const [, listClose] = balancedRange(info.skeleton, listOpen, info.skeleton.length);
          const innerCode = info.code.slice(listOpen + 1, listClose);
          const innerSkel = info.skeleton.slice(listOpen + 1, listClose);
          const names = stringLiterals(innerCode).map(s =>
            s.includes('.') && !s.startsWith('rest_framework.') ? `project:${s.split('.').pop()}` : s.split('.').pop());
          const bare = splitRanges(innerSkel, 0, innerSkel.length)
            .map(([s, e]) => innerSkel.slice(s, e).trim())
            .filter(t => t && !/^['"]/.test(t));
          settings.permissionDefaults.push({
            rel, names: [...names, ...bare.map(t => t.split('.').pop())],
            dynamic: bare.some(t => !/^[\w.]+$/.test(t))
          });
        } else {
          settings.permissionDefaults.push({ rel, names: null, dynamic: true });
        }
      }
    }
    const mw = /\bMIDDLEWARE\s*=\s*([[(])/.exec(info.skeleton);
    if (mw) {
      const open = mw.index + mw[0].length - 1;
      const [, close] = balancedRange(info.skeleton, open, info.skeleton.length);
      const entries = stringLiterals(info.code.slice(open + 1, close));
      settings.loginMiddleware.push({
        rel, present: entries.some(s => s.endsWith('LoginRequiredMiddleware'))
      });
    }
    const root = /\bROOT_URLCONF\s*=\s*(['"])([^'"]+)\1/.exec(info.code);
    if (root && !settings.rootUrlconf) settings.rootUrlconf = resolveModule(root[2], rel);
  }
  // Settings modules that disagree leave the upstream guard undecided.
  const loginMiddleware = settings.loginMiddleware.length && settings.loginMiddleware.every(s => s.present)
    ? settings.loginMiddleware[0] : null;
  const permissionDefault = (() => {
    const found = settings.permissionDefaults;
    if (!found.length) return null;
    const key = (s) => s.dynamic || !s.names ? 'dynamic' : [...s.names].sort().join(',');
    return found.every(s => key(s) === key(found[0])) ? found[0] : { rel: found[0].rel, names: null, dynamic: true };
  })();

  /** Verdict for a DRF permission list: protected / unprotected / unknown / partial (read-only anonymous). */
  const judgePermissions = (names, source) => {
    const RESTRICTING = new Set(['IsAuthenticated', 'IsAdminUser', 'DjangoModelPermissions', 'DjangoObjectPermissions']);
    const PARTIAL = new Set(['IsAuthenticatedOrReadOnly', 'DjangoModelPermissionsOrAnonReadOnly']);
    if (names === null) return { auth: 'unknown', evidence: `permission classes in ${source} could not be read` };
    if (names.length === 0) return { auth: 'unprotected', evidence: `empty permission_classes in ${source} (no permission required)` };
    const restricting = names.find(n => RESTRICTING.has(n));
    if (restricting) return { auth: 'protected', evidence: `${restricting} in ${source}` };
    const partial = names.find(n => PARTIAL.has(n));
    if (partial) return { auth: 'partial', evidence: `${partial} in ${source} allows anonymous reads` };
    if (names.every(n => n === 'AllowAny')) return { auth: 'unprotected', evidence: `AllowAny in ${source}` };
    return { auth: 'unknown', evidence: `custom permission class ${names.join(', ')} in ${source} is not recognised` };
  };

  /** A partial verdict covers mutating methods only; reads stay unknown. */
  const settlePartial = (verdict, methods) => {
    if (verdict.auth !== 'partial') return verdict;
    const mutating = methods.filter(m => MUTATING_METHODS.has(m));
    if (methods.length && mutating.length === methods.length) {
      return { auth: 'protected', evidence: verdict.evidence.replace(' allows anonymous reads', ' requires auth for writes') };
    }
    if (!mutating.length) return { auth: 'unknown', evidence: verdict.evidence };
    const perMethod = {};
    for (const m of methods) {
      perMethod[m] = MUTATING_METHODS.has(m)
        ? { auth: 'protected', evidence: verdict.evidence.replace(' allows anonymous reads', ' requires auth for writes') }
        : { auth: 'unknown', evidence: verdict.evidence };
    }
    return { auth: 'unknown', evidence: verdict.evidence, perMethod };
  };

  /**
   * Names in a permission_classes list/tuple argument or attribute value.
   * A name that resolves to a project class, or to a module outside
   * rest_framework, is not DRF's class of that name: a project's own
   * IsAuthenticated may let everyone in, so it reads as a custom permission
   * (unknown) rather than a guard.
   */
  const permissionNames = (codeText, skelText, info) => {
    const trimmed = skelText.trim();
    if (!/^[[(]/.test(trimmed)) return null;
    const open = skelText.indexOf(trimmed[0]);
    const [, close] = balancedRange(skelText, open, skelText.length);
    if (skelText.slice(close + 1).trim()) return null;
    return splitRanges(skelText, open + 1, close)
      .map(([s, e]) => skelText.slice(s, e).trim())
      .filter(Boolean)
      .map(t => {
        if (!/^[\w.]+$/.test(t)) return null;
        const parts = t.split('.');
        const last = parts[parts.length - 1];
        if (!info) return last;
        const resolved = resolveChain(parts, info);
        if (resolved.kind === 'class' || resolved.kind === 'function') return `project:${last}`;
        if (resolved.kind === 'external' && resolved.dotted.includes('.') &&
            !resolved.dotted.startsWith('rest_framework.')) return `project:${last}`;
        return last;
      });
  };

  /**
   * True when a function body turns anonymous callers away. The check must be
   * a pure negative auth test (`if not request.user.is_authenticated:`, or an
   * `or` of such tests, `... or not request.user.is_active:`) at the top
   * level of the body, before anything is returned or written, and its
   * branch must actually reject: a redirect, redirect_to_login,
   * PermissionDenied, HttpResponseForbidden, or a response with a 401/403
   * status. A 404/405 exit before the check carries no data and does not
   * undo it. A compound condition (`... and settings.STRICT`), a positive
   * branch, a check nested in another branch, a write before the check, or a
   * plain data response (JsonResponse/HttpResponse without a 401/403
   * status) does not guard.
   */
  const bodyRejectsAnonymous = (bodySkel) => {
    const lines = bodySkel.split('\n');
    const bodyLines = lines.slice(1).filter(l => l.trim());
    if (!bodyLines.length) return false;
    const bodyIndent = Math.min(...bodyLines.map(indentOf));
    const pureNegative = (condText) => {
      let c = condText.trim();
      while (c.startsWith('(') && c.endsWith(')') &&
             balancedRange(c, 0, c.length)[1] === c.length - 1) c = c.slice(1, -1).trim();
      const user = '(?:self\\.)?request\\.user';
      const atom = (t) => {
        let a = t.trim();
        while (a.startsWith('(') && a.endsWith(')') &&
               balancedRange(a, 0, a.length)[1] === a.length - 1) a = a.slice(1, -1).trim();
        return new RegExp(`^not\\s+${user}\\.(?:is_authenticated|is_staff|is_superuser|is_active)$`).test(a) ||
          new RegExp(`^${user}\\.is_anonymous$`).test(a) ||
          new RegExp(`^${user}\\.(?:is_authenticated|is_staff|is_superuser|is_active)\\s*(?:==\\s*False|is\\s+False)$`).test(a) ||
          new RegExp(`^not\\s+${user}\\.has_perm\\s*\\([\\s\\S]*\\)$`).test(a);
      };
      if (atom(c)) return true;
      // `not is_authenticated or not is_active` rejects anonymous and
      // inactive callers alike. Every part of the `or` must be such a test:
      // a part the scanner cannot read (`or settings.STRICT`) or a positive
      // part (`is_authenticated or ...`) does not qualify. A compound `and`
      // never reaches here, so a check that only sometimes rejects stays out.
      const parts = [];
      let depth = 0;
      let last = 0;
      for (let k = 0; k < c.length; k++) {
        if ('([{'.includes(c[k])) depth++;
        else if (')]}'.includes(c[k])) depth--;
        else if (depth === 0 && c.startsWith(' or ', k)) {
          parts.push(c.slice(last, k));
          last = k + 4;
          k += 3;
        }
      }
      parts.push(c.slice(last));
      return parts.length > 1 && parts.every(atom);
    };
    // The statement that starts at lines[start], with its continuation lines.
    const statementAt = (stmtLines, start) => {
      let text = '';
      let depth = 0;
      let end = start;
      for (; end < stmtLines.length; end++) {
        text += (end > start ? '\n' : '') + stmtLines[end];
        for (const ch of stmtLines[end]) depth += '([{'.includes(ch) ? 1 : ')]}'.includes(ch) ? -1 : 0;
        if (depth <= 0) break;
      }
      return { text, next: end + 1 };
    };
    // A simple statement that changes nothing on the server: every call in it
    // is a flash message, a log line or a URL/text helper. Any other call may
    // do the work of the view, so it does not qualify.
    const plain = plainCollections(bodySkel);
    const harmless = (text) => !/^\s*(?:if|elif|else|for|while|with|try|except|finally|match|async|def|class)\b/.test(text) &&
      !/\b(?:return|raise|yield|lambda)\b/.test(text) && !/[)\]]\s*\(/.test(text) &&
      [...text.matchAll(/([\w.]+)\s*\(/g)].every(m => HARMLESS_CALLS.test(m[1]) ||
        // A collection operation on a name that is a plain local collection
        // (`seen = set()`, then `seen.add(1)` in the branch). The same call
        // on any other receiver (`cart.add(1)`) may write, so it is not
        // harmless.
        (/^(\w+)\.(?:add|append|extend|insert|remove|discard|clear|pop|setdefault|update|set)$/.test(m[1]) &&
          plain.has(m[1].split('.')[0])));
    // The exit a branch always takes, or null: only harmless statements may
    // run before it (`messages.error(...)`, then `return redirect(...)`).
    const branchExit = (branchLines) => {
      const first = branchLines.findIndex(l => l.trim());
      if (first === -1) return null;
      const indent = indentOf(branchLines[first]);
      for (let j = first; j < branchLines.length;) {
        if (!branchLines[j].trim()) { j++; continue; }
        if (indentOf(branchLines[j]) !== indent) return null;
        const { text, next } = statementAt(branchLines, j);
        if (/^\s*(?:return|raise)\b/.test(text)) return text;
        if (!harmless(text)) return null;
        j = next;
      }
      return null;
    };
    const rejects = (exit) => Boolean(exit) && !/\bif\b[\s\S]*\belse\b/.test(exit) && (
      /\braise\s+[\w.]*PermissionDenied\b/.test(exit) ||
      /\breturn\b[\s\S]*\bredirect(?:_to_login)?\s*\(/.test(exit) ||
      /\breturn\b[\s\S]*\bHttpResponseForbidden\b/.test(exit) ||
      /\breturn\b[\s\S]*\bstatus(?:_code)?\s*=\s*(?:40[13]\b|[\w.]*HTTP_40[13]\b)/.test(exit));
    // An exit before the auth check that can only answer 404/405 carries no
    // data, so it does not undo the check that follows it. Anything else
    // returned or raised first (a data response, a ternary with a data
    // branch) still does.
    const safeExit = (text) => {
      const t = text.trim().replace(/^if\s+[^:]+:\s*/, '');
      return /^return\s+(?:[\w.]+\.)?(?:HttpResponseNotAllowed|HttpResponseNotFound)\s*\([^)]*\)\s*$/.test(t) ||
        /^raise\s+(?:[\w.]+\.)?Http404\s*(?:\([^)]*\))?\s*$/.test(t);
    };
    for (let i = 1; i < lines.length; i++) {
      if (!lines[i].trim() || indentOf(lines[i]) !== bodyIndent) continue;
      const cond = lines[i].match(/^\s*if\s+(.+):\s*(.*)$/);
      if (!cond || !pureNegative(cond[1])) continue;
      // Anything already returned, raised or written before the check is not
      // covered by it, including a one-line `if cond: return ...` early exit.
      // A return inside a nested function defined before the check is not an
      // exit from this view, so nested def/class blocks are skipped.
      const before = lines.slice(1, i).join('\n');
      let earlyExit = false;
      for (let j = 1; j < i; j++) {
        if (!lines[j].trim()) continue;
        if (indentOf(lines[j]) === bodyIndent && /^\s*(?:async\s+)?(?:def|class)\s/.test(lines[j])) {
          while (j + 1 < i && (!lines[j + 1].trim() || indentOf(lines[j + 1]) > bodyIndent)) j++;
          continue;
        }
        if (/\b(?:return|raise)\b/.test(lines[j]) &&
            !safeExit(statementAt(lines, j).text)) { earlyExit = true; break; }
      }
      if (hasWrite(before, bodySkel) || earlyExit) continue;
      const branchLines = cond[2] ? [cond[2]] : [];
      for (let j = i + 1; j < lines.length && (!lines[j].trim() || indentOf(lines[j]) > bodyIndent); j++) {
        branchLines.push(lines[j]);
      }
      // The branch must reject unconditionally. A nested `if settings.STRICT:
      // return redirect(...)` only sometimes rejects, and a write before the
      // redirect has already happened when the anonymous caller is turned away.
      if (rejects(branchExit(branchLines))) return true;
    }
    return false;
  };

  /**
   * True when a dispatch() writes before it hands over to super().dispatch(),
   * where the auth mixins and the DRF permission checks run. The write has
   * then happened for an anonymous caller too. A write that only runs for a
   * signed-in user does not count (inside `if request.user.is_authenticated:`,
   * or after a branch that returns for everyone else), and neither does
   * kwargs.update(...).
   */
  const writesBeforeSuperDispatch = (dispatchBody) => {
    const calls = [...dispatchBody.matchAll(SUPER_DISPATCH)];
    if (!calls.length) return false;
    const lines = dispatchBody.slice(0, calls.at(-1).index).split('\n');
    // The index of the first line after the indented block that lines[i] opens.
    const blockEnd = (i) => {
      let end = i + 1;
      while (end < lines.length && (!lines[end].trim() || indentOf(lines[end]) > indentOf(lines[i]))) end++;
      return end;
    };
    const bodyIndent = Math.min(...lines.slice(1).filter(l => l.trim()).map(indentOf));
    for (let i = 1; i < lines.length; i++) {
      const cond = lines[i].match(/^\s*if\s+(?:self\.)?request\.user\.is_authenticated\b([^:]*):/);
      if (cond && /^\s*(?:and\b.*)?$/.test(cond[1]) && !/\bor\b/.test(cond[1])) {
        i = blockEnd(i) - 1;
        continue;
      }
      if (indentOf(lines[i]) === bodyIndent &&
          /^\s*if\s+(?:not\s+(?:self\.)?request\.user\.is_authenticated|(?:self\.)?request\.user\.is_anonymous)\s*:\s*$/.test(lines[i])) {
        const block = lines.slice(i + 1, blockEnd(i)).filter(l => l.trim());
        const last = block.filter(l => indentOf(l) === indentOf(block[0])).at(-1) || '';
        if (/^\s*(?:return|raise)\b/.test(last)) return hasWrite(block.join('\n'), dispatchBody);
      }
      if (hasWrite(lines[i].replace(/\bkwargs\.update\s*\(/g, ''), dispatchBody)) return true;
    }
    return false;
  };

  const SUPER_DISPATCH = /\bsuper\s*\(\s*\)\s*\.\s*dispatch\s*\(/g;
  // Names that are plain local collections in a function body: the whole value
  // is set()/list()/dict() or a []/{...} literal, and nothing else in the body
  // binds the name. After `posts = Post.objects.all()`, `tags, n = post.tags, 1`,
  // `for tags in ...`, `with ... as tags` or `tags := ...`, and for a value like
  // `[post.tags][0]` or `[] if new else post.tags`, a collection call on the
  // name may be a real write.
  const plainCollections = (body) => {
    const plain = new Set();
    for (const m of body.matchAll(/^[ \t]*(\w+)[ \t]*=(?!=)[ \t]*(?=(?:set|list|dict)\s*\(|[[{])/gm)) {
      const [, close] = balancedRange(body, m.index + m[0].length + body.slice(m.index + m[0].length).search(/[([{]/), body.length);
      if (!/^[ \t]*(?:;|\r?\n|$)/.test(body.slice(close + 1))) continue;
      const name = `(?<![\\w.])${m[1]}\\b`;
      const bindings = body.match(new RegExp(`(?:^|;)[^=([{;\\n]*${name}[^=([{;\\n]*=(?!=)|\\bfor\\b[^:\\n]*?${name}[^:\\n]*?\\bin\\b|\\bas\\s+${name}|${name}\\s*:=`, 'gm')) || [];
      if (bindings.length === 1) plain.add(m[1]);
    }
    return plain;
  };
  // Calls that change something on the server. The collection verbs are
  // also plain set/list/dict operations, so a call on a plain local
  // collection (`seen = set(); seen.add(1)`) is skipped; on any other
  // receiver it counts, recognised or not. `post.tags.add(*tags)` is a call on
  // `post.tags`, not on the local `tags`.
  const WRITES = /\.(?:create|save|delete|update|bulk_create|bulk_update|get_or_create|update_or_create|add|remove|clear|set)\s*\(|\bsend_mail\s*\(/;
  const hasWrite = (text, body = text) => {
    const plain = plainCollections(body);
    const rest = text.replace(/(?<![\w.])(\w+)\.(?:add|remove|clear|set|update)\s*\(/g,
      (call, name) => plain.has(name) ? '' : call);
    return WRITES.test(rest);
  };
  // Calls that may run for an anonymous caller before the branch rejects.
  const HARMLESS_CALLS = new RegExp('^(?:' + [
    '(?:\\w+\\.)*messages\\.(?:debug|info|success|warning|error|add_message)',
    '(?:\\w+\\.)*_?(?:logger|logging|log|LOGGER|LOG)\\.(?:debug|info|warning|warn|error|exception|critical)',
    'print', 'str', 'len', 'dict', '_', 'gettext', 'gettext_lazy', '\\.format',
    'reverse', 'reverse_lazy', 'urlencode', 'quote', '(?:urllib\\.)?parse\\.(?:urlencode|quote)',
    '(?:self\\.)?request\\.(?:get_full_path|build_absolute_uri|get_host)',
    '(?:self\\.)?request\\.(?:GET|POST|META|COOKIES|headers|session)\\.get'
  ].join('|') + ')$');
  const GUARD_DECORATORS = new Set(['login_required', 'permission_required', 'staff_member_required']);
  // Decorators known not to guard: Django's CSRF/cache/method/header helpers,
  // DRF's configuration decorators, transactions and schema documentation.
  // Any other decorator on a view may be a project guard (an @authorize that
  // answers 401 without an API key), so it makes the verdict unknown rather
  // than unprotected.
  const HARMLESS_DECORATORS = new Set([
    'csrf_exempt', 'csrf_protect', 'requires_csrf_token', 'ensure_csrf_cookie',
    'never_cache', 'cache_page', 'cache_control', 'gzip_page',
    'vary_on_cookie', 'vary_on_headers', 'sensitive_post_parameters', 'sensitive_variables',
    'xframe_options_exempt', 'xframe_options_deny', 'xframe_options_sameorigin',
    'condition', 'etag', 'last_modified',
    'require_POST', 'require_GET', 'require_safe', 'require_http_methods',
    'login_not_required', 'api_view', 'permission_classes', 'authentication_classes',
    'renderer_classes', 'parser_classes', 'throttle_classes', 'action',
    'atomic', 'non_atomic_requests', 'swagger_auto_schema', 'extend_schema', 'extend_schema_view'
  ]);
  const KNOWN_MIXINS = new Set(['LoginRequiredMixin', 'PermissionRequiredMixin', 'UserPassesTestMixin']);
  const VIEW_BASES = new Set(['View', 'TemplateView', 'ListView', 'DetailView', 'CreateView', 'UpdateView',
    'DeleteView', 'FormView', 'RedirectView', 'ArchiveIndexView', 'YearArchiveView', 'MonthArchiveView',
    'WeekArchiveView', 'DayArchiveView', 'TodayArchiveView', 'DateDetailView', 'GenericView']);
  const DRF_BASES = new Set(['APIView', 'GenericAPIView', 'ViewSet', 'GenericViewSet', 'ModelViewSet',
    'ReadOnlyModelViewSet', 'ListAPIView', 'CreateAPIView', 'RetrieveAPIView', 'UpdateAPIView',
    'DestroyAPIView', 'ListCreateAPIView', 'RetrieveUpdateAPIView', 'RetrieveDestroyAPIView',
    'RetrieveUpdateDestroyAPIView']);

  /**
   * What a dotted expression in a file refers to:
   * { kind: 'function'|'class', def } | { kind: 'module', rel } |
   * { kind: 'external', dotted } | { kind: 'unknown', why }
   */
  const resolveChain = (parts, info, depth = 0) => {
    if (depth > 6 || !parts.length) return { kind: 'unknown', why: 'reference is too deep to follow' };
    const [first, ...rest] = parts;
    if (!rest.length) {
      const fn = info.functions.get(first);
      if (fn) return { kind: 'function', def: fn };
      const cls = info.classes.get(first);
      if (cls) return { kind: 'class', def: cls };
    }
    const imp = info.imports.get(first);
    if (!imp) {
      // A name used without an import: a known Django/DRF name still reads as itself
      // (the Flask scanner trusts @login_required the same way), anything else is unknown.
      if (!rest.length && (GUARD_DECORATORS.has(first) || KNOWN_MIXINS.has(first) || VIEW_BASES.has(first) || DRF_BASES.has(first))) {
        return { kind: 'external', dotted: first };
      }
      return { kind: 'unknown', why: `${parts.join('.')} is not defined or imported in ${info.rel}` };
    }
    if (imp.orig) {
      // from module import orig[.rest]
      if (!rest.length) {
        const modInfo = imp.moduleRel ? infoOf(imp.moduleRel) : null;
        const fn = modInfo?.functions.get(imp.orig);
        if (fn) return { kind: 'function', def: fn };
        const cls = modInfo?.classes.get(imp.orig);
        if (cls) return { kind: 'class', def: cls };
        if (imp.submoduleRel) return { kind: 'module', rel: imp.submoduleRel };
        return { kind: 'external', dotted: `${imp.moduleDotted}.${imp.orig}`.replace(/^\.+/, '') };
      }
      if (imp.submoduleRel) return resolveChain(rest, infoOf(imp.submoduleRel), depth + 1);
      const modInfo = imp.moduleRel ? infoOf(imp.moduleRel) : null;
      const cls = modInfo?.classes.get(imp.orig);
      if (cls && rest.length === 1) return { kind: 'class', def: cls, attr: rest[0] };
      return { kind: 'external', dotted: `${imp.moduleDotted}.${imp.orig}.${rest.join('.')}`.replace(/^\.+/, '') };
    }
    // import module[.sub] [as first]
    if (!rest.length) return imp.moduleRel ? { kind: 'module', rel: imp.moduleRel } : { kind: 'external', dotted: imp.moduleDotted };
    if (imp.moduleRel) {
      const modInfo = infoOf(imp.moduleRel);
      const fn = rest.length === 1 ? modInfo.functions.get(rest[0]) : null;
      if (fn) return { kind: 'function', def: fn };
      const cls = rest.length === 1 ? modInfo.classes.get(rest[0]) : null;
      if (cls) return { kind: 'class', def: cls };
      const subRel = resolveModule(imp.moduleDotted + '.' + rest[0], info.rel) ||
        resolveModule(rest[0], imp.moduleRel);
      if (subRel && rest.length > 1) return resolveChain(rest.slice(1), infoOf(subRel), depth + 1);
      if (subRel) return { kind: 'module', rel: subRel };
    }
    return { kind: 'external', dotted: `${imp.moduleDotted}.${rest.join('.')}` };
  };

  /** Last segment of what a name refers to, following import aliases. */
  const effectiveLast = (parts, info) => {
    const resolved = resolveChain(parts, info);
    if (resolved.kind === 'external') return resolved.dotted.split('.').pop();
    if (resolved.kind === 'function' || resolved.kind === 'class') return resolved.def.name;
    return parts[parts.length - 1];
  };

  /** The guard a decorator declares, or null. `onClass` for class decorators. */
  const decoratorGuard = (dec, info, methods) => {
    const parts = dec.name.split('.');
    const resolved = resolveChain(parts, info);
    const last = resolved.kind === 'external' ? resolved.dotted.split('.').pop() : parts[parts.length - 1];
    const isLocalShadow = resolved.kind === 'function' || resolved.kind === 'class';
    if (GUARD_DECORATORS.has(last) && !isLocalShadow) {
      return { auth: 'protected', evidence: `@${last} decorator` };
    }
    if (last === 'user_passes_test' && !isLocalShadow) {
      if (/^\s*lambda\s+\w+\s*:\s*True\s*$/.test(dec.argsSkel)) return null; // lets everyone in
      return /is_authenticated|is_staff|is_superuser|has_perm/.test(dec.argsSkel)
        ? { auth: 'protected', evidence: '@user_passes_test decorator' }
        : { auth: 'unknown', evidence: '@user_passes_test test could not be read' };
    }
    if (last === 'method_decorator' && !isLocalShadow) {
      const inner = dec.argsSkel.match(/\b(login_required|permission_required|staff_member_required)\b/);
      if (!inner) return null;
      const named = dec.argsCode.match(/\bname\s*=\s*['"](\w+)['"]/);
      if (!named || named[1] === 'dispatch') return { auth: 'protected', evidence: `@method_decorator(${inner[1]})` };
      const method = named[1].toUpperCase();
      if (methods.length && methods.every(m => m === method)) {
        return { auth: 'protected', evidence: `@method_decorator(${inner[1]}, name='${named[1]}')` };
      }
      const perMethod = {};
      for (const m of methods) {
        perMethod[m] = m === method
          ? { auth: 'protected', evidence: `@method_decorator(${inner[1]}, name='${named[1]}')` }
          : { auth: 'unknown', evidence: `@method_decorator(${inner[1]}) covers only ${named[1]}` };
      }
      return { auth: 'unknown', evidence: `@method_decorator(${inner[1]}) covers only ${named[1]}`, perMethod };
    }
    if (extraAuth && extraAuth.test(dec.name)) return { auth: 'protected', evidence: `@${last} decorator` };
    return null;
  };

  /**
   * The first decorator that might be a guard the scanner does not recognise,
   * or null. Known guards, known-harmless decorators and @method_decorator
   * wrapping either do not count; a project function that merely shares a
   * guard's name (its own login_required) does count, since what it does
   * cannot be shown.
   */
  const unknownDecorator = (decorators, info) => {
    for (const dec of decorators) {
      const parts = dec.name.split('.');
      const resolved = resolveChain(parts, info);
      const last = resolved.kind === 'external' ? resolved.dotted.split('.').pop() : parts[parts.length - 1];
      if (extraAuth && extraAuth.test(dec.name)) continue;
      if (last === 'method_decorator' && resolved.kind !== 'function' && resolved.kind !== 'class') {
        const firstArg = dec.argsSkel.split(',')[0].trim();
        if (/^[\w.]+$/.test(firstArg)) {
          const innerParts = firstArg.split('.');
          const innerResolved = resolveChain(innerParts, info);
          const innerLast = innerResolved.kind === 'external'
            ? innerResolved.dotted.split('.').pop() : innerParts[innerParts.length - 1];
          if ((GUARD_DECORATORS.has(innerLast) || HARMLESS_DECORATORS.has(innerLast)) &&
              innerResolved.kind !== 'function' && innerResolved.kind !== 'class') continue;
        }
        return dec;
      }
      if (HARMLESS_DECORATORS.has(last)) continue;
      if ((GUARD_DECORATORS.has(last) || last === 'user_passes_test') &&
          resolved.kind !== 'function' && resolved.kind !== 'class') continue;
      return dec;
    }
    return null;
  };

  /** Methods a decorator list restricts a view to, or null when unrestricted. */
  const decoratorMethods = (decorators) => {
    for (const dec of decorators) {
      const last = dec.name.split('.').pop();
      if (last === 'require_POST') return ['POST'];
      if (last === 'require_GET') return ['GET'];
      if (last === 'require_safe') return ['GET', 'HEAD'];
      if (last === 'require_http_methods' || last === 'api_view') {
        const listed = stringLiterals(dec.argsCode).map(s => s.toUpperCase()).filter(m => HTTP_METHODS.includes(m));
        if (listed.length) return listed;
      }
    }
    return null;
  };

  const judgeFunction = (fn, methods) => {
    const info = infoOf(fn.rel);
    const isApiView = fn.decorators.some(d => effectiveLast(d.name.split('.'), info) === 'api_view');
    for (const dec of fn.decorators) {
      const last = effectiveLast(dec.name.split('.'), info);
      if (last === 'permission_classes') {
        if (!isApiView) continue; // a plain Django view never runs DRF permissions
        const names = permissionNames(dec.argsCode, dec.argsSkel, info);
        const verdict = settlePartial(judgePermissions(names && names.every(Boolean) ? names : null, `@permission_classes on ${fn.name}`), methods);
        // An explicit permission_classes is a settled verdict; an unknown
        // decorator beside it does not reopen it.
        return { ...verdict, permissionVerdict: true };
      }
      const guard = decoratorGuard(dec, info, methods);
      if (guard) return guard;
    }
    if (bodyRejectsAnonymous(fn.bodySkel)) return { auth: 'protected', evidence: `auth check in ${fn.name} (${fn.rel})` };
    const unknownDec = unknownDecorator(fn.decorators, info);
    if (unknownDec) {
      return { auth: 'unknown', evidence: `@${unknownDec.name} decorator on ${fn.name} (${fn.rel}) is not recognised; it may guard the view` };
    }
    if (isApiView) {
      if (!permissionDefault) return { auth: 'unknown', evidence: 'DRF DEFAULT_PERMISSION_CLASSES not found in settings' };
      return settlePartial(judgePermissions(permissionDefault.names, `DEFAULT_PERMISSION_CLASSES in ${permissionDefault.rel}`), methods);
    }
    return { auth: 'unprotected', evidence: `no auth decorator on ${fn.name} (${fn.rel})` };
  };

  /** Indent of a class body's own statements (its shallowest non-blank line). */
  const classBodyIndent = (cls) => {
    const bodyLines = cls.bodySkel.split('\n').slice(1).filter(l => l.trim());
    return bodyLines.length ? Math.min(...bodyLines.map(indentOf)) : null;
  };

  /**
   * Attribute assignment at class level: { code, skel } of the value, or null.
   * Only the class body's own indent counts — a local variable of the same
   * name inside a method is not a class attribute.
   */
  const classAttr = (cls, attr) => {
    const lines = cls.bodySkel.split('\n');
    const bodyIndent = classBodyIndent(cls);
    let offset = 0;
    let found = null; // assigned twice, Python uses the last value; so does this
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const atClassLevel = i === 0 || (bodyIndent !== null && indentOf(line) === bodyIndent);
      const m = atClassLevel && line.match(new RegExp(
        i === 0 ? `^:\\s*${attr}\\s*(?::[^=\\n]+)?=\\s*` : `^[ \\t]*${attr}\\s*(?::[^=\\n]+)?=\\s*`));
      if (m) {
        const from = offset + m[0].length;
        const first = cls.bodySkel[from];
        if (first === '[' || first === '(' || first === '{') {
          const [, close] = balancedRange(cls.bodySkel, from, cls.bodySkel.length);
          found = { code: cls.bodyCode.slice(from, close + 1), skel: cls.bodySkel.slice(from, close + 1) };
        } else {
          const lineEnd = cls.bodySkel.indexOf('\n', from);
          const to = lineEnd === -1 ? cls.bodySkel.length : lineEnd;
          found = { code: cls.bodyCode.slice(from, to), skel: cls.bodySkel.slice(from, to) };
        }
      }
      offset += line.length + 1;
    }
    return found;
  };

  /** Index in the class body where a method is defined at class level, or -1. */
  const classMethodIndex = (cls, name) => {
    const bodyIndent = classBodyIndent(cls);
    if (bodyIndent === null) return -1;
    const lines = cls.bodySkel.split('\n');
    let offset = 0;
    for (let i = 1; i < lines.length; i++) {
      offset += lines[i - 1].length + 1;
      if (indentOf(lines[i]) !== bodyIndent) continue;
      const m = lines[i].match(new RegExp(`^[ \\t]*(?:async[ \\t]+)?def[ \\t]+${name}[ \\t]*\\(`));
      if (m) return offset + m[0].search(/def\s/);
    }
    return -1;
  };

  /** Decorator lines directly above a class-level method definition. */
  const classMethodDecorators = (cls, name) => {
    const bodyIndent = classBodyIndent(cls);
    if (bodyIndent === null) return [];
    const lines = cls.bodySkel.split('\n');
    const defLine = lines.findIndex((l, i) => i > 0 && indentOf(l) === bodyIndent &&
      new RegExp(`^[ \\t]*(?:async[ \\t]+)?def[ \\t]+${name}[ \\t]*\\(`).test(l));
    if (defLine === -1) return [];
    const decorators = [];
    for (let i = defLine - 1; i > 0 && indentOf(lines[i]) === bodyIndent && /^\s*@/.test(lines[i]); i--) {
      decorators.unshift(lines[i].trim());
    }
    return decorators;
  };

  /** Methods a class defines handlers for (get/post/...), at class-body indent. */
  const classHandlerMethods = (cls) => {
    const bodyIndent = classBodyIndent(cls);
    if (bodyIndent === null) return [];
    const found = [];
    for (const line of cls.bodySkel.split('\n').slice(1)) {
      if (indentOf(line) !== bodyIndent) continue;
      const m = line.match(/^[ \t]*(?:async[ \t]+)?def[ \t]+(get|post|put|patch|delete|head|options)[ \t]*\(/);
      if (m) found.push(m[1].toUpperCase());
    }
    return [...new Set(found)];
  };

  /** A class's bases, resolved: [{ expr, last, resolved }]. */
  const classBases = (cls) => {
    const info = infoOf(cls.rel);
    return cls.bases.map(expr => {
      const parts = expr.match(/^[\w.]+/)?.[0].split('.') || [];
      const resolved = resolveChain(parts, info);
      return { expr, last: resolved.kind === 'external' ? resolved.dotted.split('.').pop() : (parts[parts.length - 1] || ''), resolved };
    });
  };

  /** The class and its project-defined bases, nearest first. */
  const classHierarchy = (cls, seen = new Set()) => {
    const key = `${cls.rel}#${cls.name}`;
    if (seen.has(key)) return [];
    seen = new Set(seen).add(key);
    const out = [cls];
    for (const base of classBases(cls)) {
      if (base.resolved.kind === 'class') out.push(...classHierarchy(base.resolved.def, seen));
    }
    return out;
  };

  /**
   * True when a project class is recognisably a view (a generic/DRF base or a
   * known mixin somewhere in its hierarchy, or handler methods of its own).
   * A project base that is none of those is a mixin whose dispatch behaviour
   * cannot be read: it may guard, so it makes the verdict unknown.
   */
  const classLooksLikeView = (cls) => classHierarchy(cls).some(c =>
    classHandlerMethods(c).length > 0 ||
    classBases(c).some(b => VIEW_BASES.has(b.last) || DRF_BASES.has(b.last) || KNOWN_MIXINS.has(b.last)));

  /** True when a decorator is the LoginRequiredMiddleware opt-out for dispatch. */
  const isLoginNotRequiredDecorator = (dec, info) => {
    const last = effectiveLast(dec.name.split('.'), info);
    if (last === 'login_not_required') return true;
    if (last !== 'method_decorator') return false;
    const firstArg = dec.argsSkel.split(',')[0].trim();
    if (!/^[\w.]+$/.test(firstArg)) return false;
    if (effectiveLast(firstArg.split('.'), info) !== 'login_not_required') return false;
    const named = dec.argsCode.match(/\bname\s*=\s*['"](\w+)['"]/);
    return !named || named[1] === 'dispatch';
  };

  /** True when the class or a project base opts out of LoginRequiredMiddleware. */
  const classLoginNotRequired = (cls) => classHierarchy(cls).some(c =>
    c.decorators.some(dec => isLoginNotRequiredDecorator(dec, infoOf(c.rel))) ||
    classMethodDecorators(c, 'dispatch').some(line => /@[\w.]*login_not_required\b/.test(line)));

  const judgeClassInner = (cls, methods, depth = 0, seen = new Set()) => {
    const key = `${cls.rel}#${cls.name}`;
    if (depth > 6 || seen.has(key)) return { auth: 'unknown', evidence: `class hierarchy of ${cls.name} could not be followed` };
    seen = new Set(seen).add(key);
    const info = infoOf(cls.rel);

    for (const dec of cls.decorators) {
      const guard = decoratorGuard(dec, info, methods);
      if (guard) return guard;
    }

    const bases = classBases(cls);
    const isDrf = bases.some(b => DRF_BASES.has(b.last)) ||
      bases.some(b => b.resolved.kind === 'class' && judgeClassIsDrf(b.resolved.def, depth, seen));
    // dispatch() decorated or checking the caller itself guards every method.
    if (classMethodDecorators(cls, 'dispatch')
        .some(line => /\b(?:login_required|permission_required|staff_member_required)\b/.test(line))) {
      return { auth: 'protected', evidence: `auth decorator on ${cls.name}.dispatch (${cls.rel})` };
    }
    const dispatchIndex = classMethodIndex(cls, 'dispatch');
    const dispatchBody = dispatchIndex === -1 ? '' : pyFunctionBody(cls.bodySkel, dispatchIndex);
    if (dispatchIndex !== -1 && bodyRejectsAnonymous(dispatchBody)) {
      return { auth: 'protected', evidence: `auth check in ${cls.name}.dispatch (${cls.rel})` };
    }
    // A dispatch() that never calls super().dispatch() bypasses the mixin and
    // DRF permission checks that live in dispatch: they cannot be shown to apply.
    // One that writes first has done so before those checks run.
    const skipsSuper = dispatchIndex !== -1 && dispatchBody.search(SUPER_DISPATCH) === -1;
    const dispatchOverride = skipsSuper || writesBeforeSuperDispatch(dispatchBody);
    const overrideUnknown = {
      auth: 'unknown',
      evidence: skipsSuper
        ? `${cls.name}.dispatch overrides dispatch without calling super().dispatch() (${cls.rel})`
        : `${cls.name}.dispatch writes before it calls super().dispatch(), where the auth check runs (${cls.rel})`
    };

    // A get_permissions() override decides the permissions at runtime (it may
    // return [AllowAny()] for some methods), so permission_classes and the
    // settings default cannot be shown to apply.
    if (isDrf && classHierarchy(cls).some(c => classMethodIndex(c, 'get_permissions') !== -1)) {
      return { auth: 'unknown', evidence: `get_permissions() is overridden on ${cls.name} or a base class (${cls.rel})` };
    }
    if (isDrf && classHierarchy(cls).some(c =>
        classMethodIndex(c, 'check_permissions') !== -1 || classMethodIndex(c, 'check_object_permissions') !== -1)) {
      return { auth: 'unknown', evidence: `check_permissions() is overridden on ${cls.name} or a base class (${cls.rel})` };
    }

    const permissionAttr = classAttr(cls, 'permission_classes');
    if (permissionAttr && (isDrf || !bases.some(b => VIEW_BASES.has(b.last)))) {
      const names = permissionNames(permissionAttr.code, permissionAttr.skel, info);
      const verdict = settlePartial(judgePermissions(names && names.every(Boolean) ? names : null, `permission_classes on ${cls.name} (${cls.rel})`), methods);
      return dispatchOverride && verdict.auth === 'protected' ? overrideUnknown : { ...verdict, permissionVerdict: true };
    }

    let unknown = null;
    let blockedBy = null; // a base whose dispatch runs before a later mixin's
    let inheritedPermission = null; // a base's permission_classes verdict
    for (const base of bases) {
      if (KNOWN_MIXINS.has(base.last) && base.resolved.kind !== 'class') {
        if (base.last === 'PermissionRequiredMixin' &&
            !classAttr(cls, 'permission_required') && classMethodIndex(cls, 'get_permission_required') === -1) {
          unknown = unknown || { auth: 'unknown', evidence: `PermissionRequiredMixin on ${cls.name} without a permission_required attribute` };
          continue;
        }
        if (base.last === 'UserPassesTestMixin' && classMethodIndex(cls, 'test_func') === -1) {
          unknown = unknown || { auth: 'unknown', evidence: `UserPassesTestMixin on ${cls.name} without test_func` };
          continue;
        }
        if (dispatchOverride) { unknown = unknown || overrideUnknown; continue; }
        if (!blockedBy) return { auth: 'protected', evidence: `${base.last} on ${cls.name} (${cls.rel})` };
        if (blockedBy === 'unknown') {
          unknown = unknown || { auth: 'unknown', evidence: `${base.last} on ${cls.name} sits behind a base class that could not be resolved` };
        }
        // Behind a known View base the mixin's dispatch never runs: not a guard.
        continue;
      }
      if (base.resolved.kind === 'class') {
        const verdict = judgeClass(base.resolved.def, methods, depth + 1, seen);
        if (verdict.permissionVerdict) {
          // permission_classes is inherited like any class attribute: the
          // nearest definition wins over the settings default, including an
          // inherited AllowAny or [].
          inheritedPermission = inheritedPermission || verdict;
          if (!blockedBy && !(verdict.auth === 'protected' && dispatchOverride)) {
            return { ...verdict, evidence: `${verdict.evidence}, inherited by ${cls.name}` };
          }
          if (verdict.auth === 'protected' && dispatchOverride) unknown = unknown || overrideUnknown;
        } else if (verdict.auth === 'protected' && dispatchOverride) unknown = unknown || overrideUnknown;
        else if (verdict.auth === 'protected' && !blockedBy) {
          return { auth: 'protected', evidence: `${verdict.evidence}, inherited by ${cls.name}` };
        }
        if (verdict.auth === 'unknown' && !verdict.permissionVerdict) unknown = unknown || verdict;
        // A project mixin that is not recognisably a view may guard in its
        // dispatch (an ObjectPermissionRequiredMixin): unknown, not "no auth
        // mixin". A recognisable plain view base stays unprotected.
        const unknownMixin = verdict.auth === 'unprotected' && !verdict.permissionVerdict &&
          !classLooksLikeView(base.resolved.def);
        if (unknownMixin) {
          unknown = unknown || { auth: 'unknown', evidence: `mixin ${base.expr} on ${cls.name} (${cls.rel}) is not recognised; it may guard the view` };
        }
        if (!blockedBy) blockedBy = (verdict.auth === 'unknown' || unknownMixin) && !verdict.permissionVerdict ? 'unknown' : 'view';
        continue;
      }
      if (VIEW_BASES.has(base.last) || DRF_BASES.has(base.last) || base.last === 'AccessMixin') {
        if (!blockedBy) blockedBy = 'view';
        continue;
      }
      if (base.last === 'object') continue;
      // An external base we cannot read may guard, or may shadow a later mixin.
      unknown = unknown || { auth: 'unknown', evidence: `base class ${base.expr} of ${cls.name} could not be resolved` };
      if (!blockedBy) blockedBy = 'unknown';
    }
    if (unknown) return unknown;
    if (inheritedPermission) {
      // An inherited permission_classes was found but sits behind a base whose
      // dispatch runs first: a non-protected verdict stands, a protected one
      // cannot be shown to run. Either way the settings default does not apply.
      return inheritedPermission.auth === 'protected'
        ? { auth: 'unknown', evidence: `${inheritedPermission.evidence}, but it sits behind a base class whose dispatch runs first` }
        : inheritedPermission;
    }

    const unknownDec = unknownDecorator(cls.decorators, info);
    if (unknownDec) {
      return { auth: 'unknown', evidence: `@${unknownDec.name} decorator on ${cls.name} (${cls.rel}) is not recognised; it may guard the view` };
    }
    if (isDrf) {
      if (!permissionDefault) return { auth: 'unknown', evidence: 'DRF DEFAULT_PERMISSION_CLASSES not found in settings' };
      const verdict = settlePartial(judgePermissions(permissionDefault.names, `DEFAULT_PERMISSION_CLASSES in ${permissionDefault.rel}`), methods);
      return dispatchOverride && verdict.auth === 'protected' ? overrideUnknown : verdict;
    }
    return { auth: 'unprotected', evidence: `no auth mixin or decorator on ${cls.name} (${cls.rel})` };
  };

  /** judgeClassInner, with handler-method guards overlaid per method. */
  const judgeClass = (cls, methods, depth = 0, seen = new Set()) => {
    const inner = judgeClassInner(cls, methods, depth, seen);
    // DRF sets login_required = False on APIViews, so LoginRequiredMiddleware
    // skips them; a @method_decorator(login_not_required, ...) opt-out does
    // the same for a class-based view.
    const verdict = {
      ...inner,
      ...(judgeClassIsDrf(cls, 0, new Set()) ? { middlewareExempt: true } : {}),
      ...(classLoginNotRequired(cls) ? { loginNotRequired: true } : {})
    };
    if (verdict.auth === 'protected' || !methods.length) return verdict;
    const guarded = new Set();
    const unknownGuarded = new Set();
    const info = infoOf(cls.rel);
    for (const handler of ['dispatch', 'get', 'post', 'put', 'patch', 'delete', 'head', 'options']) {
      const lines = classMethodDecorators(cls, handler);
      if (lines.some(line => /\b(?:login_required|permission_required|staff_member_required)\b/.test(line))) {
        if (handler === 'dispatch') return { ...verdict, auth: 'protected', perMethod: undefined, evidence: `auth decorator on ${cls.name}.dispatch (${cls.rel})` };
        guarded.add(handler.toUpperCase());
        continue;
      }
      const decs = lines.map(line => {
        const m = line.match(/^@([\w.]+)\s*(\()?/);
        return m ? { name: m[1], argsSkel: m[2] ? line.slice(line.indexOf('(') + 1, line.lastIndexOf(')')) : '', argsCode: '' } : null;
      }).filter(Boolean);
      if (unknownDecorator(decs, info)) {
        if (handler === 'dispatch') {
          if (verdict.auth === 'unprotected' && !verdict.permissionVerdict) {
            return { ...verdict, auth: 'unknown', evidence: `unrecognised decorator on ${cls.name}.dispatch (${cls.rel}) may guard the view` };
          }
        } else unknownGuarded.add(handler.toUpperCase());
      }
    }
    if (!guarded.size && !unknownGuarded.size) return verdict;
    if (!guarded.size && verdict.auth === 'unprotected' && !verdict.permissionVerdict &&
        methods.every(m => unknownGuarded.has(m))) {
      return { ...verdict, auth: 'unknown', evidence: `unrecognised decorator on ${cls.name} handler methods (${cls.rel}) may guard the view` };
    }
    if (methods.every(m => guarded.has(m))) {
      return { ...verdict, auth: 'protected', perMethod: undefined, evidence: `auth decorator on ${cls.name} handler methods (${cls.rel})` };
    }
    const perMethod = {};
    for (const m of methods) {
      perMethod[m] = guarded.has(m)
        ? { auth: 'protected', evidence: `auth decorator on ${cls.name}.${m.toLowerCase()} (${cls.rel})` }
        : unknownGuarded.has(m) && verdict.auth === 'unprotected' && !verdict.permissionVerdict
          ? { auth: 'unknown', evidence: `unrecognised decorator on ${cls.name}.${m.toLowerCase()} (${cls.rel}) may guard the view` }
          : (verdict.perMethod?.[m] || verdict);
    }
    return { ...verdict, perMethod };
  };

  const judgeClassIsDrf = (cls, depth, seen) => {
    if (depth > 6 || seen.has(`${cls.rel}#${cls.name}`)) return false;
    const info = infoOf(cls.rel);
    return cls.bases.some(expr => {
      const parts = expr.match(/^[\w.]+/)?.[0].split('.') || [];
      if (DRF_BASES.has(effectiveLast(parts, info))) return true;
      const resolved = resolveChain(parts, info);
      return resolved.kind === 'class' && judgeClassIsDrf(resolved.def, depth + 1, new Set(seen).add(`${cls.rel}#${cls.name}`));
    });
  };

  /**
   * Judge one view expression from a URL conf.
   * Returns { auth, evidence, methods, viewName } — methods [] means ANY.
   */
  const judgeView = (exprCode, exprSkel, info) => {
    const skel = exprSkel.trim();
    const code = exprCode.trim();

    // Wrappers in the URL conf: login_required(view), permission_required('x')(view),
    // csrf_exempt(view), require_POST(view), cache_page(60)(view), ...
    const wrapper = skel.match(/^([\w.]+)\s*\(/);
    if (wrapper) {
      const [open, close] = balancedRange(skel, wrapper[0].length - 1, skel.length);
      const innerSkel = skel.slice(open + 1, close);
      const innerCode = code.slice(open + 1, close);
      const rest = skel.slice(close + 1).trim();
      const last = effectiveLast(wrapper[1].split('.'), info);
      const wrapperResolved = resolveChain(wrapper[1].split('.'), info);
      const isLocalShadow = wrapperResolved.kind === 'function' || wrapperResolved.kind === 'class';
      if (rest.startsWith('(')) {
        // factory()(view): permission_required('app.codename')(view)
        const [o2, c2] = balancedRange(skel, skel.indexOf('(', close), skel.length);
        const viewSkel = skel.slice(o2 + 1, c2);
        const viewCode = code.slice(o2 + 1, c2);
        if (last === 'user_passes_test' && !isLocalShadow) {
          const inner = judgeView(viewCode, viewSkel, info);
          if (/^\s*lambda\s+\w+\s*:\s*True\s*$/.test(innerSkel)) return inner; // lets everyone in
          if (/is_authenticated|is_staff|is_superuser|has_perm/.test(innerSkel)) {
            return { ...inner, auth: 'protected', perMethod: undefined, evidence: 'user_passes_test(...) wrapper in URL conf' };
          }
          return inner.auth === 'protected' ? inner
            : { ...inner, auth: 'unknown', perMethod: undefined, evidence: 'user_passes_test test in URL conf could not be read' };
        }
        if (GUARD_DECORATORS.has(last) && !isLocalShadow) {
          const inner = judgeView(viewCode, viewSkel, info);
          return { ...inner, auth: 'protected', perMethod: undefined, evidence: `${last}(...) wrapper in URL conf` };
        }
        const inner = judgeView(viewCode, viewSkel, info);
        if (HARMLESS_DECORATORS.has(last) && !isLocalShadow) return inner;
        return inner.auth === 'unprotected' && !inner.permissionVerdict
          ? { ...inner, auth: 'unknown', perMethod: undefined, evidence: `${wrapper[1]}(...) wrapper in URL conf is not recognised; it may guard the view` }
          : inner;
      }
      if (!rest) {
        if (GUARD_DECORATORS.has(last) && !isLocalShadow) {
          const inner = judgeView(innerCode, innerSkel, info);
          return { ...inner, auth: 'protected', perMethod: undefined, evidence: `${last}(...) wrapper in URL conf` };
        }
        if (last === 'require_POST' || last === 'require_GET' || last === 'require_safe' || last === 'require_http_methods') {
          const inner = judgeView(innerCode, innerSkel, info);
          const methods = last === 'require_POST' ? ['POST'] : last === 'require_GET' ? ['GET']
            : last === 'require_safe' ? ['GET', 'HEAD']
            : stringLiterals(innerCode).map(s => s.toUpperCase()).filter(m => HTTP_METHODS.includes(m));
          // require_http_methods(['POST'], view) is not a real form; the decorator form is handled on the def.
          return { ...inner, methods: inner.methods.length ? inner.methods : methods };
        }
        if (HARMLESS_DECORATORS.has(last) && !isLocalShadow) {
          return judgeView(innerCode, innerSkel, info);
        }
        if (last === 'login_not_required' && !isLocalShadow) {
          const inner = judgeView(innerCode, innerSkel, info);
          return { ...inner, loginNotRequired: true };
        }
        // An unrecognised wrapper (including the project's own function that
        // merely shares a guard's name) may guard the view it wraps.
        if (/^[\w.]+$/.test(innerSkel.trim()) || /\.as_view\s*\(/.test(innerSkel)) {
          const inner = judgeView(innerCode, innerSkel, info);
          return inner.auth === 'unprotected' && !inner.permissionVerdict
            ? { ...inner, auth: 'unknown', perMethod: undefined, evidence: `${wrapper[1]}(...) wrapper in URL conf is not recognised; it may guard the view` }
            : inner;
        }
      }
    }

    // Class-based view: HomeView.as_view() / views.HomeView.as_view({'get': 'list'})
    const asView = skel.match(/^([\w.]+)\.as_view\s*\(/);
    if (asView) {
      const [open, close] = balancedRange(skel, asView[0].length - 1, skel.length);
      const dictKeys = stringLiterals(code.slice(open + 1, close)).map(s => s.toUpperCase()).filter(m => HTTP_METHODS.includes(m));
      // as_view(permission_classes=[AllowAny]) overrides the class attribute
      // at runtime; which permissions apply cannot be shown from the class.
      if (/\bpermission_classes\s*=/.test(skel.slice(open + 1, close))) {
        const resolvedKw = resolveChain(asView[1].split('.'), info);
        const handlerMethods = resolvedKw.kind === 'class' ? classHandlerMethods(resolvedKw.def) : [];
        return {
          auth: 'unknown', evidence: `permission_classes passed to ${asView[1]}.as_view() in URL conf`,
          methods: dictKeys.length ? dictKeys : handlerMethods, viewName: asView[1].split('.').pop(),
          middlewareExempt: true
        };
      }
      const resolved = resolveChain(asView[1].split('.'), info);
      if (resolved.kind === 'class') {
        const handlerMethods = classHandlerMethods(resolved.def);
        const methods = dictKeys.length ? dictKeys : handlerMethods;
        const verdict = judgeClass(resolved.def, methods);
        return { ...verdict, methods, viewName: resolved.def.name };
      }
      if (resolved.kind === 'external') {
        const last = resolved.dotted.split('.').pop();
        if (VIEW_BASES.has(last) || DRF_BASES.has(last)) {
          const methods = dictKeys;
          if (DRF_BASES.has(last)) {
            if (!permissionDefault) return { auth: 'unknown', evidence: 'DRF DEFAULT_PERMISSION_CLASSES not found in settings', methods, viewName: last, middlewareExempt: true };
            const verdict = settlePartial(judgePermissions(permissionDefault.names, `DEFAULT_PERMISSION_CLASSES in ${permissionDefault.rel}`), methods);
            return { ...verdict, methods, viewName: last, middlewareExempt: true };
          }
          return { auth: 'unprotected', evidence: `Django generic view ${last} without an auth mixin`, methods, viewName: last };
        }
      }
      return { auth: 'unknown', evidence: `view class ${asView[1]} could not be resolved`, methods: dictKeys, viewName: asView[1], unresolved: true };
    }

    if (/^lambda\b/.test(skel)) {
      return bodyRejectsAnonymous(skel)
        ? { auth: 'protected', evidence: 'auth check in lambda view', methods: [], viewName: 'lambda' }
        : { auth: 'unprotected', evidence: 'lambda view without an auth check', methods: [], viewName: 'lambda' };
    }

    if (/^[\w.]+$/.test(skel)) {
      if (/(^|\.)admin\.site\.urls$/.test(skel) || skel === 'admin.site.urls') {
        return { auth: 'protected', evidence: 'Django admin site (staff login required)', methods: [], viewName: skel };
      }
      const resolved = resolveChain(skel.split('.'), info);
      if (resolved.kind === 'function') {
        const methods = decoratorMethods(resolved.def.decorators) || [];
        const verdict = judgeFunction(resolved.def, methods);
        const fnInfo = infoOf(resolved.def.rel);
        const loginNotRequired = resolved.def.decorators.some(d => effectiveLast(d.name.split('.'), fnInfo) === 'login_not_required');
        const middlewareExempt = resolved.def.decorators.some(d => effectiveLast(d.name.split('.'), fnInfo) === 'api_view');
        return { ...verdict, methods, viewName: resolved.def.name, loginNotRequired, middlewareExempt };
      }
      if (resolved.kind === 'class') {
        // A class referenced without as_view() is not a callable view; judge it anyway, cautiously.
        const methods = classHandlerMethods(resolved.def);
        const verdict = judgeClass(resolved.def, methods);
        return { ...verdict, methods, viewName: resolved.def.name };
      }
      return { auth: 'unknown', evidence: `view ${skel} could not be resolved`, methods: [], viewName: skel, unresolved: true };
    }

    return { auth: 'unknown', evidence: 'view expression could not be read', methods: [], viewName: code.slice(0, 60), unresolved: true };
  };

  const record = (route, info, index) => {
    const line = lineAt(info.code, index);
    const methods = route.methods.length ? route.methods : ['ANY'];
    const verdictFor = (method) => route.perMethod?.[method] || route;
    for (const method of methods) {
      const verdict = verdictFor(method);
      if (Array.isArray(ctx.routes)) {
        ctx.routes.push({
          method, path: route.path, line, framework: 'Django', file: info.rel,
          auth: verdict.auth, evidence: verdict.evidence
        });
      }
    }
    const exposed = methods.filter(m => verdictFor(m).auth !== 'protected');
    if (!exposed.length) return;
    const snippet = (info.lines[line - 1] || '').trim();
    const unknown = exposed.some(m => verdictFor(m).auth === 'unknown');
    const evidence = verdictFor(exposed[0]).evidence;
    if (ADMIN_ROUTE_PATTERNS.some(p => p.test(route.path))) {
      findings.push({
        ruleId: 'AUTH-001', severity: 'CRITICAL', file: info.rel, line, snippet,
        ...(unknown ? { confidence: 'LOW' } : {}),
        title: `Django Admin Route Missing Authentication: ${exposed.join('/')} ${route.path}`,
        description: `Django view for "${route.path}" (${route.viewName}) has no login/permission guard shown to apply: ${evidence}.`,
        remediation: 'Add @login_required or @permission_required to the view, LoginRequiredMixin/PermissionRequiredMixin to the class, or permission_classes = [IsAuthenticated] for a DRF view.'
      });
    } else {
      const mutating = exposed.filter(m => MUTATING_METHODS.has(m));
      if (mutating.length && !isPublicByDesign(route.path)) {
        const signup = mutating.length === 1 && mutating[0] === 'POST' && /\/(?:users?|accounts?|members?|customers?)\/?$/i.test(route.path);
        findings.push({
          ruleId: 'AUTH-002', severity: signup ? 'MEDIUM' : 'HIGH', file: info.rel, line, snippet,
          ...(unknown || signup ? { confidence: 'LOW' } : {}),
          title: `State-Modifying Route Without Auth: ${mutating.join('/')} ${route.path}`,
          description: `Django view for "${mutating.join('/')} ${route.path}" (${route.viewName}) changes state but has no guard shown to apply: ${evidence}.` +
            (signup ? ' A POST to this path is usually account registration, which is public by design; confirm it cannot set privileged fields such as a role.' : ''),
          remediation: 'Add @login_required or @permission_required to the view, LoginRequiredMixin/PermissionRequiredMixin to the class, or permission_classes = [IsAuthenticated] for a DRF view.'
        });
      }
    }
  };

  /** Expand one list of URL entries under a prefix. `stack` guards include cycles. */
  const expandEntries = (entries, info, prefix, stack) => {
    for (const { start, end } of entries) {
      const entrySkel = info.skeleton.slice(start, end).trim();
      const entryCode = info.code.slice(start, end).trim();
      if (!entrySkel) continue;
      const lead = info.skeleton.slice(start, end).search(/\S/);
      const index = start + (lead === -1 ? 0 : lead);

      const call = entrySkel.match(/^(path|re_path|url)\s*\(/);
      if (!call) {
        // A referenced pattern list, router.urls, static()/media helpers, anything dynamic.
        if (/^[\w.]+$/.test(entrySkel)) {
          const local = info.urlLists.get(entrySkel);
          if (local) { expandEntries(local, info, prefix, stack); continue; }
          const resolved = resolveChain(entrySkel.split('.'), info);
          if (resolved.kind === 'module') { expandModule(resolved.rel, prefix, stack, info, index); continue; }
        }
        if (/\bstatic\s*\(|\bmedia\b/.test(entrySkel)) continue;
        record({
          path: joinPath(prefix, ''), auth: 'unknown', methods: [], viewName: entryCode.slice(0, 60),
          evidence: 'URL pattern could not be read (dynamic urlpatterns)'
        }, info, index);
        continue;
      }

      const open = entrySkel.indexOf('(', call[0].length - 1);
      const [, close] = balancedRange(entrySkel, open, entrySkel.length);
      const args = splitRanges(entrySkel, open + 1, close)
        .map(([s, e]) => ({ skel: entrySkel.slice(s, e), code: entryCode.slice(s, e) }));
      if (args.length < 2) continue;
      const routeLiteral = stringLiteral(args[0].code);
      const routePart = routeLiteral === null ? null
        : call[1] === 'path' ? routeLiteral : regexPath(routeLiteral);
      const routePath = routePart === null ? joinPath(prefix, '<dynamic>') : joinPath(prefix, routePart);
      const view = args[1];

      const includeCall = view.skel.trim().match(/^include\s*\(/);
      if (includeCall) {
        expandInclude(view, info, routePath === '/' ? '' : routePath.replace(/\/$/, ''), stack, index);
        continue;
      }
      if (routePart === null) {
        record({
          path: routePath, auth: 'unknown', methods: [], viewName: view.code.trim().slice(0, 60),
          evidence: 'route path is not a string literal'
        }, info, index);
        continue;
      }
      let verdict = judgeView(view.code, view.skel, info);
      // The middleware guards a resolved view unless it opts out. DRF views
      // are exempt (DRF sets login_required = False on them), and an
      // unresolved view stays unknown: it may opt out or be a DRF view.
      if (loginMiddleware && verdict.auth !== 'protected' && !verdict.loginNotRequired &&
          !verdict.middlewareExempt && !verdict.unresolved) {
        verdict = { ...verdict, auth: 'protected', perMethod: undefined, evidence: `LoginRequiredMiddleware in ${loginMiddleware.rel}` };
      }
      record({ path: routePath, ...verdict }, info, index);
    }
  };

  const expandModule = (rel, prefix, stack, fromInfo, index) => {
    const info = rel ? infoOf(rel) : null;
    if (!info || !info.urlpatterns) {
      record({
        path: joinPath(prefix, ''), auth: 'unknown', methods: [], viewName: rel || 'include target',
        evidence: 'included URL conf could not be found'
      }, fromInfo, index);
      return;
    }
    if (stack.includes(rel)) {
      record({
        path: joinPath(prefix, ''), auth: 'unknown', methods: [], viewName: rel,
        evidence: 'include() cycle in URL confs'
      }, fromInfo, index);
      return;
    }
    expandEntries(info.urlpatterns, info, prefix, [...stack, rel]);
  };

  const expandInclude = (view, info, prefix, stack, index) => {
    const skel = view.skel.trim();
    const code = view.code.trim();
    const open = skel.indexOf('(');
    const [, close] = balancedRange(skel, open, skel.length);
    const args = splitRanges(skel, open + 1, close)
      .map(([s, e]) => ({ skel: skel.slice(s, e), code: code.slice(s, e) }));
    if (!args.length) return;
    let target = args[0];
    // include((patterns, app_name), namespace='x')
    if (/^\s*\(/.test(target.skel)) {
      const tOpen = target.skel.indexOf('(');
      const [, tClose] = balancedRange(target.skel, tOpen, target.skel.length);
      const inner = splitRanges(target.skel, tOpen + 1, tClose)
        .map(([s, e]) => ({ skel: target.skel.slice(s, e), code: target.code.slice(s, e) }));
      if (inner.length) target = inner[0];
    }
    const literal = stringLiteral(target.code);
    if (literal !== null) {
      expandModule(resolveModule(literal, info.rel), prefix, stack, info, index);
      return;
    }
    if (/^\s*\[/.test(target.skel)) {
      const listOpen = target.skel.indexOf('[');
      const [, listClose] = balancedRange(target.skel, listOpen, target.skel.length);
      // Entries are offsets into the include argument; rebase them onto the file
      // by expanding a synthetic info view is overkill — parse entry text directly.
      const base = info.code.indexOf(target.code.trim());
      const entries = splitRanges(target.skel, listOpen + 1, listClose)
        .map(([s, e]) => ({ start: (base === -1 ? index : base) + s, end: (base === -1 ? index : base) + e }));
      expandEntries(entries, info, prefix, stack);
      return;
    }
    const expr = target.skel.trim();
    // include(router.urls): DRF router routes are out of scope for this version
    if (/\brouter\b.*\.urls$/.test(expr) || /\.urls$/.test(expr) && !resolveChain(expr.split('.'), info).rel) {
      const resolved = resolveChain(expr.split('.'), info);
      if (resolved.kind !== 'module') {
        record({
          path: joinPath(prefix, ''), auth: 'unknown', methods: [], viewName: expr,
          evidence: 'router.urls routes are not resolved in this version'
        }, info, index);
        return;
      }
    }
    if (/^[\w.]+$/.test(expr)) {
      const local = info.urlLists.get(expr);
      if (local) { expandEntries(local, info, prefix, stack); return; }
      const parts = expr.split('.');
      if (parts[parts.length - 1] === 'urlpatterns') {
        const resolved = resolveChain(parts.slice(0, -1), info);
        if (resolved.kind === 'module') { expandModule(resolved.rel, prefix, stack, info, index); return; }
      }
      const resolved = resolveChain(parts, info);
      if (resolved.kind === 'module') { expandModule(resolved.rel, prefix, stack, info, index); return; }
    }
    record({
      path: joinPath(prefix, ''), auth: 'unknown', methods: [], viewName: expr.slice(0, 60),
      evidence: 'include() target could not be resolved'
    }, info, index);
  };

  // Roots are URL confs nobody includes; an included conf is expanded under its prefix only.
  const urlconfs = pyRels.filter(rel => infoOf(rel).urlpatterns);
  const included = new Set();
  for (const rel of urlconfs) {
    const info = infoOf(rel);
    for (const m of info.code.matchAll(/\binclude\s*\(\s*(['"])([^'"]+)\1/g)) {
      const target = resolveModule(m[2], rel);
      if (target) included.add(target);
    }
  }
  let roots = urlconfs.filter(rel => !included.has(rel));
  if (!roots.length && settings.rootUrlconf) roots = [settings.rootUrlconf];
  if (!roots.length) roots = urlconfs;
  for (const rel of roots) {
    const info = infoOf(rel);
    expandEntries(info.urlpatterns, info, '', [rel]);
    if (info.dynamicUrlpatterns) {
      record({
        path: '/', auth: 'unknown', methods: [], viewName: 'urlpatterns',
        evidence: 'urlpatterns is built dynamically and could not be read fully'
      }, info, Math.max(0, info.skeleton.search(/\burlpatterns\s*\+?=/)));
    }
  }
  return findings;
}
