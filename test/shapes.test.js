import test from 'node:test';
import assert from 'node:assert/strict';
import { loadShapes, compare } from './shapes/run.mjs';

const WANTS = /^(?:protected|not protected|unprotected|unknown|(?:no )?AUTH-\d+)$/;

for (const { file, shapes } of loadShapes()) {
  test(`shapes: ${file} gives the recorded results`, async () => {
    assert.equal(new Set(shapes.map(s => s.name)).size, shapes.length, 'shape names are unique');
    for (const s of shapes) assert.match(s.want, WANTS, s.name);
    const diffs = (await Promise.all(shapes.map(compare))).filter(Boolean);
    const lines = diffs.map(d =>
      `${d.regression ? 'REGRESSION' : 'changed'}: ${d.shape.name} (want: ${d.shape.want})\n    was ${JSON.stringify(d.was)}\n    now ${JSON.stringify(d.now)}`);
    assert.equal(diffs.length, 0,
      `${diffs.length} of ${shapes.length} results changed.\n${lines.join('\n')}\nRun "npm run shapes" to see them all, and "npm run shapes -- --update" to record intended changes.`);
  });
}
