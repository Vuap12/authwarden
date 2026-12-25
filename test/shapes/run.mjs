/**
 * Regression shapes: small projects whose verdict must not change by accident.
 *
 * Every shape came from a reader's report, a review, or a try to break a fix.
 * test/shapes/*.json hold them:
 *
 *   name    what the shape shows
 *   want    the right answer:
 *             "protected" | "not protected" | "unprotected" | "unknown"
 *                                the label of its route (the POST route, if there are several)
 *             "AUTH-003"         the rule must report it with HIGH or CRITICAL severity
 *             "no AUTH-003"      the rule must stay quiet
 *   files   path -> lines
 *   result  what the scanner says today: all routes, then the AUTH findings
 *   known   true when today's result is wrong, and that is known
 *
 * `npm test` fails when any result changes. `npm run shapes` lists the changes,
 * and `npm run shapes -- --update` records them. A shape that was right and is
 * now wrong is never recorded: fix the scanner instead.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runScan } from '../../src/index.js';

const DIR = path.dirname(fileURLToPath(import.meta.url));

export function loadShapes() {
  return fs.readdirSync(DIR).filter(f => f.endsWith('.json')).sort()
    .map(file => ({ file, shapes: JSON.parse(fs.readFileSync(path.join(DIR, file), 'utf8')) }));
}

export function saveShapes(file, shapes) {
  fs.writeFileSync(path.join(DIR, file), JSON.stringify(shapes, null, 2) + '\n');
}

/** Scans one shape and returns { result, right }. */
export async function judge(shape) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-shape-'));
  try {
    for (const [rel, lines] of Object.entries(shape.files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, lines.join('\n'));
    }
    const { routes, findings } = await runScan(dir, {});
    const auth = findings.filter(f => /^AUTH-/.test(f.ruleId));
    const result = [
      ...routes.map(r => `${r.method} ${r.path || r.name || ''} ${r.auth}`.replace(/ +/g, ' ')).sort(),
      ...auth.map(f => `${f.ruleId} ${f.severity} ${f.confidence || ''}`.trim()).sort()
    ];
    return { result, right: isRight(shape.want, routes, auth) };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function isRight(want, routes, auth) {
  const rule = want.match(/^(no )?(AUTH-\d+)$/);
  if (rule) {
    const hits = auth.filter(f => f.ruleId === rule[2]);
    return rule[1] ? hits.length === 0 : hits.some(f => /^(?:HIGH|CRITICAL)$/.test(f.severity));
  }
  const label = (routes.find(r => r.method === 'POST') || routes[0])?.auth;
  return want === 'not protected' ? Boolean(label) && label !== 'protected' : label === want;
}

/** What changed for a shape, or null: { shape, was, now, regression }. */
export async function compare(shape) {
  const { result, right } = await judge(shape);
  const known = !right;
  if (JSON.stringify(result) === JSON.stringify(shape.result) && known === Boolean(shape.known)) return null;
  return { shape, was: shape.result, now: result, right, regression: !right && Boolean(shape.result) && !shape.known };
}
