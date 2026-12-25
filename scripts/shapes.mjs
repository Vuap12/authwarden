#!/usr/bin/env node
/**
 * Compares the scanner with the recorded results in test/shapes/*.json.
 *   npm run shapes              list what changed
 *   npm run shapes -- --update  record the changes; refuses a right answer that became wrong
 */
import { loadShapes, saveShapes, compare } from '../test/shapes/run.mjs';

const update = process.argv.includes('--update');
let total = 0;
let regressions = 0;
let changed = 0;
let known = 0;
for (const { file, shapes } of loadShapes()) {
  const diffs = await Promise.all(shapes.map(compare));
  total += shapes.length;
  diffs.forEach((d, i) => {
    if (!d) return;
    changed++;
    if (d.regression) regressions++;
    const kind = d.regression ? 'REGRESSION' : !d.was ? 'new' : d.right ? 'fixed or still right' : 'still wrong';
    console.log(`${kind}: ${file}: ${d.shape.name} (want: ${d.shape.want})\n  was ${JSON.stringify(d.was || null)}\n  now ${JSON.stringify(d.now)}`);
    if (!update || d.regression) return;
    const { name, want, files } = d.shape;
    shapes[i] = { name, want, files, result: d.now, ...(d.right ? {} : { known: true }) };
  });
  known += shapes.filter(s => s.known).length;
  if (update && diffs.some(d => d && !d.regression)) saveShapes(file, shapes);
}
console.log(`${total} shapes, ${changed} changed, ${regressions} regressions, ${known} known to be wrong`);
if (regressions) console.log('A shape that was right is wrong now. It is not recorded: fix the scanner.');
process.exitCode = regressions || (changed && !update) ? 1 : 0;
