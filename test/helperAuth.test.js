import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

// An auth check made in a function the handler calls: where the function lives does not matter,
// what it does without a session does.

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-helperauth-'));
  for (const [rel, content] of Object.entries({ 'package.json': '{"dependencies":{"next":"16.5.2"}}', ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return { route: res.routes[0], missing: res.findings.filter(f => /^AUTH-00[124]$/.test(f.ruleId)).map(f => f.ruleId) };
}

const THROWING = `import { auth } from './auth';
export async function whoami() {
  const session = await auth();
  if (!session) throw new Error('Unauthorized');
  return session.user.id;
}
`;
const NULLABLE = THROWING.replace("throw new Error('Unauthorized')", 'return null');
const action = (use, spec = '../lib/user', extra = '') => `'use server';
${spec ? `import { whoami } from '${spec}';` : ''}
import { db } from '../lib/db';
${extra}
export async function addPost(formData: FormData) {
  ${use}
  await db.post.create({ data: { title: String(formData.get('title')) } });
}
`;
const isProtected = async (files, evidence) => {
  const { route, missing } = await scan(files);
  assert.equal(route.auth, 'protected', JSON.stringify(route));
  assert.deepEqual(missing, []);
  if (evidence) assert.match(route.evidence, evidence);
};
const isReported = async (files, ruleId = 'AUTH-004') => {
  const { route, missing } = await scan(files);
  assert.equal(route.auth, 'unprotected', JSON.stringify(route));
  assert.deepEqual(missing, [ruleId]);
};
const CALL = 'const owner = await whoami();';

test('a helper imported from another file that throws without a session protects the action', async () => {
  await isProtected({ 'app/actions.ts': action(CALL), 'lib/user.ts': THROWING }, /whoami\(\) \(lib\/user\.ts\)/);
});

test('the helper is found through aliases, barrel files, cache() and other helpers', async () => {
  await isProtected({ 'app/actions.ts': action(CALL, '@/lib/user'), 'lib/user.ts': THROWING });
  await isProtected({ 'src/app/actions.ts': action(CALL, '@/lib/user'), 'src/lib/user.ts': THROWING });
  await isProtected({ 'app/actions.ts': action(CALL, '../lib'), 'lib/index.ts': "export { whoami } from './user';", 'lib/user.ts': THROWING });
  await isProtected({ 'app/actions.ts': action(CALL, '../lib'), 'lib/index.ts': "export * from './user';", 'lib/user.ts': THROWING });
  await isProtected({ 'app/actions.ts': action(CALL, '../lib/user.js'), 'lib/user.ts': THROWING });
  await isProtected({
    'app/actions.ts': action(CALL),
    'lib/user.ts': "import { cache } from 'react';\nimport { auth } from './auth';\nexport const whoami = cache(async () => {\n  const session = await auth();\n  if (!session) redirect('/login');\n  return session.user.id;\n});\n"
  });
  await isProtected({
    'app/actions.ts': action(CALL),
    'lib/user.ts': "import { inner } from './session';\nexport const whoami = async () => (await inner()).id;\n",
    'lib/session.ts': THROWING.replace('whoami', 'inner')
  });
});

test('Route Handlers and Pages Router handlers are judged the same way', async () => {
  const body = '  const owner = await whoami();\n  await db.post.create({ data: { owner } });\n';
  const route = `import { whoami } from '@/lib/user';\nexport async function POST(req: Request) {\n${body}  return Response.json({ ok: true });\n}\n`;
  await isProtected({ 'app/api/posts/route.ts': route, 'lib/user.ts': THROWING }, /whoami/);
  await isReported({ 'app/api/posts/route.ts': route, 'lib/user.ts': NULLABLE }, 'AUTH-002');
  const page = `import { whoami } from '../../lib/user';\nexport default async function handler(req, res) {\n  if (req.method !== 'POST') return res.status(405).end();\n${body}  res.json({ ok: true });\n}\n`;
  await isProtected({ 'pages/api/posts.ts': page, 'lib/user.ts': THROWING }, /whoami/);
});

test('a helper that returns null protects only a caller that rejects null', async () => {
  // 1.17.4 counted the same-file form as a check
  const local = NULLABLE.replace(/import .*\n/, '').replace('export ', '');
  await isReported({ 'app/actions.ts': action(CALL, null, "import { auth } from '../auth';\n" + local) });
  await isReported({ 'app/actions.ts': action(CALL), 'lib/user.ts': NULLABLE });
  await isProtected({ 'app/actions.ts': action(CALL + "\n  if (!owner) throw new Error('Unauthorized');"), 'lib/user.ts': NULLABLE });
  await isProtected({
    'app/actions.ts': action("const { user } = await whoami();\n  if (!user) return { error: 'Sign in' };"),
    'lib/user.ts': "import { auth } from './auth';\nexport async function whoami() {\n  const session = await auth();\n  return { user: session?.user ?? null };\n}\n"
  });
  // jwt.verify throws, but this helper turns the error into null
  await isReported({
    'app/actions.ts': action(CALL),
    'lib/user.ts': "import jwt from 'jsonwebtoken';\nexport async function whoami() {\n  try {\n    return jwt.verify(await cookie(), process.env.SECRET).sub;\n  } catch {\n    return null;\n  }\n}\n"
  });
});

test('a helper that returns a 401 response protects a handler that returns it', async () => {
  const lib = "import { auth } from './auth';\nexport async function whoami() {\n  const session = await auth();\n  if (!session) return new Response('No', { status: 401 });\n  return null;\n}\n";
  const route = (use) => `import { whoami } from '@/lib/user';\nexport async function POST(req: Request) {\n  ${use}\n  await db.post.create({ data: {} });\n  return Response.json({ ok: true });\n}\n`;
  await isProtected({ 'app/api/posts/route.ts': route('const denied = await whoami();\n  if (denied) return denied;'), 'lib/user.ts': lib });
  await isReported({ 'app/api/posts/route.ts': route('await whoami();'), 'lib/user.ts': lib }, 'AUTH-002');
});

test('a helper that checks nothing, or whose error is dropped, does not protect', async () => {
  await isReported({ 'app/actions.ts': action(CALL), 'lib/user.ts': "import { cookies } from 'next/headers';\nexport async function whoami() {\n  return (await cookies()).get('uid')?.value;\n}\n" });
  for (const use of [
    'const owner = await whoami().catch(() => null);',
    'try { await whoami(); } catch (e) { console.log(e); }',
    'whoami();' // not awaited: it rejects after the write
  ]) await isReported({ 'app/actions.ts': action(use), 'lib/user.ts': THROWING });
  // A lookup of some other user is not the caller, even when the action rejects a missing one
  await isReported({
    'app/actions.ts': action("const found = await whoami(String(formData.get('email')));\n  if (!found) throw new Error('No such user');"),
    'lib/user.ts': "import { db } from './db';\nexport async function whoami(email: string) {\n  const user = await getUser(email);\n  return user;\n}\n"
  });
});

test('helpers that call each other do not loop', async () => {
  await isReported({
    'app/actions.ts': action(CALL),
    'lib/user.ts': "import { b } from './b';\nexport async function whoami() { return b(); }\n",
    'lib/b.ts': "import { whoami } from './user';\nexport async function b() { return whoami(); }\n"
  });
});

test('a check that some path skips does not protect', async () => {
  // the helper is only called in one branch
  await isReported({ 'app/actions.ts': action("if (formData.get('checkout')) {\n    return whoami();\n  }"), 'lib/user.ts': THROWING });
  await isReported({ 'app/actions.ts': action("if (formData.get('checkout')) return whoami();"), 'lib/user.ts': THROWING });
  await isReported({ 'app/actions.ts': action("const owner = formData.get('x') ? await whoami() : null;"), 'lib/user.ts': THROWING });
  // the helper lets a request without a cookie through before it verifies the token
  await isReported({
    'app/actions.ts': action(CALL),
    'lib/user.ts': "import { verifyToken } from './session';\nexport async function whoami() {\n  const cookie = (await cookies()).get('session');\n  if (!cookie) return null;\n  const data = await verifyToken(cookie.value);\n  return data.user;\n}\n"
  });
  // the helper has an option that turns the check off
  await isReported({
    'app/actions.ts': action('await whoami({ skipAuth: true });'),
    'lib/user.ts': "import { auth } from './auth';\nexport async function whoami(opts) {\n  if (!opts?.skipAuth) {\n    const session = await auth();\n    if (!session) throw new Error('Unauthorized');\n  }\n  return {};\n}\n"
  });
});

test('a helper that returns the known caller first and throws otherwise protects', async () => {
  await isProtected({
    'app/actions.ts': action(CALL),
    'lib/user.ts': "import { auth } from './auth';\nexport async function whoami() {\n  const session = await auth();\n  if (session) return session.user.id;\n  throw new Error('Unauthorized');\n}\n"
  });
});

test('row 9: the safe shape is protected', async () => {
  await isProtected({
    'package.json': '{"dependencies":{"next":"16.5.2"},"imports":{"#lib/*":"./lib/*.ts"}}',
    'app/actions.ts': action('await whoami();', '#lib/user'),
    'lib/user.ts': THROWING
  });
});

test('row 9: the unsafe shape is still reported', async () => {
  await isReported({
    'package.json': '{"dependencies":{"next":"16.5.2"},"imports":{"#lib/*":"./lib/*.ts"}}',
    'app/actions.ts': action('await whoami();', '#lib/user'),
    'lib/user.ts': NULLABLE
  });
});

const withImports = (imports) => JSON.stringify({ dependencies: { next: '16.5.2' }, imports });

test('package.json imports: the most specific entry decides which file is judged', async () => {
  const files = { 'app/actions.ts': action('await whoami();', '#lib/user'), 'lib/user.ts': THROWING, 'other/user.ts': NULLABLE };
  await isProtected({ ...files, 'package.json': withImports({ '#*': './other/*.ts', '#lib/*': './lib/*.ts' }) });
  await isReported({ ...files, 'package.json': withImports({ '#*': './lib/user.ts', '#lib/*': './other/*.ts' }) });
  // an entry without a wildcard wins over every pattern
  await isProtected({ ...files, 'package.json': withImports({ '#lib/*': './other/*.ts', '#lib/user': './lib/user.ts' }) });
  await isReported({ ...files, 'package.json': withImports({ '#lib/*': './lib/*.ts', '#lib/user': './other/user.ts' }) });
  // a compiled name maps to its source
  await isProtected({ ...files, 'package.json': withImports({ '#lib/*': './lib/*.js' }) });
});

test('package.json imports: only the nearest package.json counts', async () => {
  const files = {
    'apps/web/app/actions.ts': action('await whoami();', '#lib/user'),
    'apps/web/lib/user.ts': THROWING,
    'lib/user.ts': THROWING
  };
  await isProtected({ ...files, 'apps/web/package.json': withImports({ '#lib/*': './lib/*.ts' }) }, /apps\/web\/lib\/user\.ts/);
  await isReported({ ...files, 'package.json': withImports({ '#lib/*': './lib/*.ts' }), 'apps/web/package.json': withImports(undefined) });
});

test('package.json imports: a target that is not one project file is not followed', async () => {
  const files = { 'app/actions.ts': action('await whoami();', '#lib/user'), 'lib/user.ts': THROWING };
  for (const target of [null, 'some-package/*', '../lib/*.ts', ['./lib/*.ts'], { development: './lib/*.ts', default: './prod/*.ts' }]) {
    await isReported({ ...files, 'package.json': withImports({ '#*': './lib/user.ts', '#lib/*': target }) });
  }
  await isReported({ ...files, 'package.json': '{ "dependencies": { "next": "16.5.2" }, "imports": { "#lib/*": "./lib/*.ts" }' });
});

test('row 6: the safe shape is protected', async () => {
  await isProtected({
    'app/actions.ts': action('await user.whoami();', '', "import * as user from '../lib/user';"),
    'lib/user.ts': THROWING
  });
});

test('row 6: the unsafe shape is still reported', async () => {
  await isReported({
    'app/actions.ts': action('await user.whoami();', '', "import * as user from '../lib/user';"),
    'lib/user.ts': NULLABLE
  });
});

test('a helper called only inside a function that may never run does not protect', async () => {
  for (const use of [
    'const f = async () => { await whoami(); };',
    'const f = async () => await whoami();',
    'async function f() { await whoami(); }',
    'const f: () => Promise<void> = async () => { await whoami(); };',
    'const f = async () => { await whoami(); };\n  if (formData.get("x")) await f();',
    'formData.forEach(async () => { await whoami(); });',
    'await Promise.all(formData.getAll("ids").map(async (id) => { await whoami(); }));',
    'setTimeout(async () => { await whoami(); }, 0);',
    'after(async () => { await whoami(); });',
    'await load().catch(async () => { await whoami(); });'
  ]) await isReported({ 'app/actions.ts': action(use), 'lib/user.ts': THROWING });
  // the answer of a helper that returns null is only checked in there
  await isReported({
    'app/actions.ts': action('const f = async () => { const me = await whoami(); if (!me) throw new Error("Unauthorized"); };'),
    'lib/user.ts': NULLABLE
  });
  // the same shape one call further away
  await isReported({
    'app/actions.ts': action('await whoami();'),
    'lib/user.ts': "import { check } from './check';\nexport async function whoami() {\n  const f = async () => { await check(); };\n  return 1;\n}\n",
    'lib/check.ts': THROWING.replace('whoami', 'check')
  });
});

test('a helper called inside a function that does run still protects', async () => {
  const WRITE = "await db.post.create({ data: { title: 'x' } });";
  const body = (inner) => `'use server';\nimport { whoami } from '../lib/user';\nimport { db } from '../lib/db';\nexport async function addPost(formData: FormData) {\n  ${inner}\n}\n`;
  for (const inner of [
    `return db.$transaction(async (tx) => {\n    await whoami();\n    ${WRITE}\n  });`,
    `return withErrors(async () => {\n    await whoami();\n    ${WRITE}\n  });`,
    `const run = async () => {\n    await whoami();\n    ${WRITE}\n  };\n  return run();`,
    `const run = async () => {\n    await whoami();\n    ${WRITE}\n  };\n  return withErrors(run);`,
    `const guard = async () => { await whoami(); };\n  await guard();\n  ${WRITE}`
  ]) await isProtected({ 'app/actions.ts': body(inner), 'lib/user.ts': THROWING });
});

test('a local value with the name of the imported helper is not that helper', async () => {
  await isReported({ 'app/actions.ts': action('const { whoami } = tools;\n  await whoami();'), 'lib/user.ts': THROWING });
  await isReported({
    'app/actions.ts': action('const user = { whoami: async () => {} };\n  await user.whoami();', '', "import * as user from '../lib/user';"),
    'lib/user.ts': THROWING
  });
});

test('a list callback that checks the caller and does the write itself is protected', async () => {
  const file = (body) => `'use server';\nimport { whoami } from '../lib/user';\nimport { db } from '../lib/db';\nexport async function removePosts(ids: string[]) {\n  ${body}\n}\n`;
  const both = 'async (id) => { await whoami(); await db.post.delete({ where: { id } }); }';
  await isProtected({ 'app/actions.ts': file(`await Promise.all(ids.map(${both}));`), 'lib/user.ts': THROWING });
  await isProtected({ 'app/actions.ts': file(`ids.forEach(${both});`), 'lib/user.ts': THROWING });
  // a write outside the callback is not covered by the check in it
  await isReported({ 'app/actions.ts': file(`ids.forEach(${both});\n  await db.post.create({ data: { title: 'x' } });`), 'lib/user.ts': THROWING });
  await isReported({ 'app/actions.ts': file("ids.forEach(async () => { await whoami(); });\n  ids.forEach(async (id) => { await db.post.delete({ where: { id } }); });"), 'lib/user.ts': THROWING });
});
