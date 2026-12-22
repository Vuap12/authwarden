import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

// From a reader reply to the Next.js Proxy write-up: an owner check against a Server Action
// argument passed as a check, and routes guarded only by proxy.ts looked as safe as checked ones.

function tmpTree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-actionargs-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

async function scan(files) {
  const dir = tmpTree(files);
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return res;
}

const action = (sig, ...body) => ({
  'package.json': '{"dependencies":{"next":"16.5.2"}}',
  'app/actions/posts.ts': [
    "'use server';",
    "import { verifySession } from '@/lib/dal';",
    "import { db } from '@/lib/db';",
    '',
    `export async function ${sig} {`,
    ...body.map(l => '  ' + l),
    '}',
    ''
  ].join('\n')
});
const idor = async (files) => (await scan(files)).findings.filter(f => f.ruleId === 'AUTH-003').map(f => `${f.file}:${f.line}:${f.severity}`);

test('an owner check against a Server Action argument is not a check', async () => {
  const cases = [
    // the reported shape: session checked, owner compared with an argument the caller picks
    action('deletePost(postId: string, userId: string)',
      'await verifySession();',
      'const post = await db.post.findUnique({ where: { id: postId } });',
      "if (post.authorId !== userId) throw new Error('Forbidden');",
      'return post;'),
    // scoped write keyed by the argument
    action('deletePost(postId: string, userId: string)',
      'await verifySession();',
      'await db.post.findFirst({ where: { id: postId, authorId: userId } });'),
    // destructured argument object
    action('deletePost({ postId, userId }: { postId: string; userId: string })',
      'await verifySession();',
      'const post = await db.post.findUnique({ where: { id: postId } });',
      "if (post.authorId !== userId) throw new Error('Forbidden');",
      'return post;')
  ];
  for (const files of cases) {
    const got = await idor(files);
    assert.ok(got.includes('app/actions/posts.ts:7:HIGH'), JSON.stringify(got) + '\n' + files['app/actions/posts.ts']);
  }
});

test('the finding names the argument', async () => {
  const res = await scan(action('deletePost(postId: string, userId: string)',
    'await verifySession();',
    'const post = await db.post.findUnique({ where: { id: postId } });',
    "if (post.authorId !== userId) throw new Error('Forbidden');",
    'return post;'));
  const f = res.findings.find(x => x.ruleId === 'AUTH-003');
  assert.match(f.description, /`userId`, which comes from the arguments of this Server Action/);
});

test('an owner check against the session stays clean', async () => {
  const cases = [
    action('deletePost(postId: string)',
      'const { userId } = await verifySession();',
      'const post = await db.post.findUnique({ where: { id: postId } });',
      "if (post.authorId !== userId) throw new Error('Forbidden');",
      'return post;'),
    // the argument is compared with the verified identity first
    action('deletePost(postId: string, userId: string)',
      'const session = await verifySession();',
      "if (userId !== session.userId) throw new Error('Forbidden');",
      'const post = await db.post.findFirst({ where: { id: postId, authorId: userId } });',
      'return post;'),
    // an owner key whose value is the session, next to an argument of the same name
    action('listMine(postId: string, userId: string)',
      'const session = await verifySession();',
      'return db.post.findFirst({ where: { id: postId, userId: session.userId } });')
  ];
  for (const files of cases) {
    assert.deepEqual(await idor(files), [], files['app/actions/posts.ts']);
  }
});

test('an argument check outside Server Actions is unchanged', async () => {
  // A plain exported function in a file without 'use server' is not callable from the client.
  const got = await idor({
    'lib/posts.ts': [
      "import { db } from './db';",
      'export async function loadPost(postId: string, userId: string) {',
      '  const post = await db.post.findUnique({ where: { id: postId } });',
      "  if (post.authorId !== userId) throw new Error('Forbidden');",
      '  return post;',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(got, []);
});

const proxyApp = (handler) => ({
  'package.json': '{"dependencies":{"next":"16.5.2"}}',
  'proxy.ts': [
    "import { NextResponse } from 'next/server';",
    'export function proxy(request) {',
    "  if (!request.cookies.get('session')) return NextResponse.redirect(new URL('/login', request.url));",
    '  return NextResponse.next();',
    '}',
    "export const config = { matcher: ['/api/invoices/:path*'] };",
    ''
  ].join('\n'),
  'app/api/invoices/[id]/route.ts': handler
});

test('a route guarded only by proxy.ts is marked proxyOnly', async () => {
  const res = await scan(proxyApp([
    "import { db } from '@/lib/db';",
    'export async function GET(req, { params }) {',
    '  const { id } = await params;',
    '  return Response.json(await db.invoice.findMany({ where: { id } }));',
    '}',
    ''
  ].join('\n')));
  const r = res.routes.find(x => x.path === '/api/invoices/[id]');
  assert.equal(r.auth, 'protected');
  assert.equal(r.proxyOnly, true);
  assert.match(r.evidence, /middleware \(proxy\.ts\)/);
  assert.equal(res.stats.routes.proxyOnly, 1);
});

test('a route that checks the session itself is not proxyOnly', async () => {
  const res = await scan(proxyApp([
    "import { verifySession } from '@/lib/dal';",
    "import { db } from '@/lib/db';",
    'export async function GET(req, { params }) {',
    '  const { userId } = await verifySession();',
    '  const { id } = await params;',
    '  return Response.json(await db.invoice.findFirst({ where: { id, ownerId: userId } }));',
    '}',
    ''
  ].join('\n')));
  const r = res.routes.find(x => x.path === '/api/invoices/[id]');
  assert.equal(r.auth, 'protected');
  assert.equal(r.proxyOnly, undefined);
  assert.equal(res.stats.routes.proxyOnly, 0);
});

// Second round from the same reader, on 1.17.0: form fields, a single input object, deleteMany.

test('owner values read from a form or an input object are caller-chosen', async () => {
  const cases = [
    action('deletePost(formData: FormData)',
      'await verifySession();',
      "const userId = String(formData.get('userId'));",
      "const post = await db.post.findUnique({ where: { id: String(formData.get('postId')) } });",
      "if (post.authorId !== userId) throw new Error('Forbidden');",
      'return post;'),
    action('deletePost(prevState: unknown, formData: FormData)',
      'await verifySession();',
      'const { postId, userId } = Object.fromEntries(formData);',
      'const post = await db.post.findUnique({ where: { id: String(postId) } });',
      "if (post.authorId !== userId) return { error: 'Forbidden' };",
      'return post;'),
    action('deletePost(input: { postId: string; userId: string })',
      'await verifySession();',
      'const post = await db.post.findUnique({ where: { id: input.postId } });',
      "if (post.authorId !== input.userId) throw new Error('Forbidden');",
      'return post;'),
    action('deletePost(formData: FormData)',
      'await verifySession();',
      "const post = await db.post.findUnique({ where: { id: String(formData.get('postId')) } });",
      "if (post.authorId !== formData.get('userId')) throw new Error('Forbidden');",
      'return post;')
  ];
  for (const files of cases) {
    const got = await idor(files);
    assert.ok(got.some(g => g.startsWith('app/actions/posts.ts:') && g.endsWith(':HIGH')), JSON.stringify(got) + '\n' + files['app/actions/posts.ts']);
  }
});

test('deleteMany and updateMany by id are lookups', async () => {
  assert.deepEqual(await idor(action('deletePost(postId: string)',
    'await verifySession();',
    'await db.post.deleteMany({ where: { id: postId } });')), ['app/actions/posts.ts:7:HIGH']);
  assert.deepEqual(await idor(action('deletePost(postId: string, userId: string)',
    'await verifySession();',
    'await db.post.deleteMany({ where: { id: postId, authorId: userId } });')), ['app/actions/posts.ts:7:HIGH']);
  assert.deepEqual(await idor(action('renamePost(postId: string, title: string)',
    'await verifySession();',
    'await db.post.updateMany({ where: { id: postId }, data: { title } });')), ['app/actions/posts.ts:7:HIGH']);
  assert.deepEqual(await idor(action('deletePost(postId: string)',
    'const { userId } = await verifySession();',
    'await db.post.deleteMany({ where: { id: postId, authorId: userId } });')), []);
});

test('an owner variable assigned from request input is not a check', async () => {
  const express = (assign, where) => ({
    'r.js': [
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      `  ${assign}`,
      `  const order = await Order.findOne({ where: ${where} });`,
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  const flagged = [
    express('const userId = req.query.userId;', '{ id: req.params.id, userId }'),
    express("const ownerId = req.headers['x-user-id'];", '{ id: req.params.id, ownerId }'),
    express("const uid = req.get('x-user-id');", '{ id: req.params.id, userId: uid }'),
    express('const { userId } = req.body;', '{ id: req.params.id, userId }')
  ];
  for (const files of flagged) assert.deepEqual(await idor(files), ['r.js:3:HIGH'], files['r.js']);
  const clean = [
    express('const userId = req.user.id;', '{ id: req.params.id, userId }'),
    express('const { userId } = req.auth;', '{ id: req.params.id, userId }')
  ];
  for (const files of clean) assert.deepEqual(await idor(files), [], files['r.js']);
});

test('a user id forwarded in a header to a Next.js Route Handler is not a check', async () => {
  const res = await scan({
    'package.json': '{"dependencies":{"next":"16.5.2"}}',
    'app/api/invoices/[id]/route.ts': [
      "import { headers } from 'next/headers';",
      "import { db } from '@/lib/db';",
      'export async function GET(req, { params }) {',
      "  const userId = (await headers()).get('x-user-id');",
      '  const { id } = await params;',
      '  return Response.json(await db.invoice.findFirst({ where: { id, ownerId: userId } }));',
      '}',
      ''
    ].join('\n')
  });
  const f = res.findings.filter(x => x.ruleId === 'AUTH-003');
  assert.equal(f.length, 1);
  assert.match(f[0].description, /`userId`, which is read from the request/);
});

test('a server-set body key assigned to a variable still counts', async () => {
  const got = await idor({
    'insecurity.js': 'exports.appendUserId = () => (req, res, next) => { req.body.UserId = tokenMap[jwtFrom(req)].data.id; next(); };\n',
    'r.js': [
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const UserId = req.body.UserId;',
      '  const order = await Order.findOne({ where: { id: req.params.id, UserId } });',
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(got, []);
});

// Third round: the value reaches the query through an intermediate name (zod parse / safeParse).

test('owner values that pass through a parsed object are still caller-chosen', async () => {
  const zod = (sig, ...body) => {
    const files = action(sig, ...body);
    files['app/actions/posts.ts'] = files['app/actions/posts.ts'].replace(
      "import { db } from '@/lib/db';",
      "import { db } from '@/lib/db';\nconst Schema = z.object({ postId: z.string(), userId: z.string() });"
    );
    return files;
  };
  const flagged = [
    zod('deletePost(formData: FormData)',
      'await verifySession();',
      'const data = Schema.parse(Object.fromEntries(formData));',
      'await db.post.deleteMany({ where: { id: data.postId, authorId: data.userId } });'),
    zod('deletePost(prev: unknown, formData: FormData)',
      'await verifySession();',
      'const parsed = Schema.safeParse(Object.fromEntries(formData));',
      "if (!parsed.success) return { error: 'invalid' };",
      'const { postId, userId } = parsed.data;',
      'await db.post.deleteMany({ where: { id: postId, authorId: userId } });'),
    zod('deletePost(formData: FormData)',
      'await verifySession();',
      'const data = Schema.parse(Object.fromEntries(formData));',
      'await db.post.deleteMany({ where: { id: data.postId, ownerId: data.userId } });')
  ];
  for (const files of flagged) {
    const got = await idor(files);
    assert.equal(got.length, 1, JSON.stringify(got) + '\n' + files['app/actions/posts.ts']);
    assert.match(got[0], /:HIGH$/);
  }
  // Checked against the session first: clean.
  assert.deepEqual(await idor(zod('deletePost(formData: FormData)',
    'const session = await verifySession();',
    'const { postId, userId } = Schema.parse(Object.fromEntries(formData));',
    "if (userId !== session.userId) throw new Error('Forbidden');",
    'await db.post.deleteMany({ where: { id: postId, authorId: userId } });')), []);
});

test('an owner id unpacked from a verified token is the caller, not caller input', async () => {
  const route = (assign) => ({
    'r.js': [
      "router.post('/2fa/verify', async (req, res) => {",
      `  ${assign}`,
      '  const user = await User.findOne({ where: { id: req.params.id, userId } });',
      '  res.json(user);',
      '});',
      ''
    ].join('\n')
  });
  for (const assign of [
    'const { userId } = security.verify(req.body.tmpToken) && security.decode(req.body.tmpToken);',
    "const { userId } = jwt.verify(req.headers.authorization.split(' ')[1], secret);"
  ]) assert.deepEqual(await idor(route(assign)), [], assign);
});

// Fourth round: decoding a token is not verifying it, and a parsed object built from form fields.

test('a token that is only decoded is caller input; a verified one is the caller', async () => {
  const jwtAction = (line) => {
    const files = action('deletePost(postId: string, formData: FormData)',
      'await verifySession();',
      line,
      'await db.post.deleteMany({ where: { id: postId, authorId: userId } });');
    files['app/actions/posts.ts'] = files['app/actions/posts.ts'].replace("'use server';", "'use server';\nimport jwt from 'jsonwebtoken';");
    return files;
  };
  const decoded = await idor(jwtAction("const { userId } = jwt.decode(String(formData.get('token')));"));
  assert.equal(decoded.length, 1, JSON.stringify(decoded));
  assert.deepEqual(await idor(jwtAction("const { userId } = jwt.verify(String(formData.get('token')), process.env.SECRET);")), []);
});

test('a parsed object built from form fields keeps the owner id caller-chosen', async () => {
  const files = action('deletePost(postId: string, formData: FormData)',
    'await verifySession();',
    "const parsed = Schema.safeParse({ userId: formData.get('userId') });",
    'if (!parsed.success) return;',
    'await db.post.deleteMany({ where: { id: postId, authorId: parsed.data.userId } });');
  const got = await idor(files);
  assert.equal(got.length, 1, JSON.stringify(got));
});

// Fifth round: owner ids renamed through helpers, and auth checks made inside a same-file helper.

test('an owner id renamed through a same-file helper is still caller-chosen', async () => {
  const files = action('deletePost(postId: string, formData: FormData)',
    'await verifySession();',
    'const owner = ownerFrom(formData);',
    'await db.post.deleteMany({ where: { id: postId, authorId: owner } });');
  files['app/actions/posts.ts'] = files['app/actions/posts.ts'].replace(
    "import { db } from '@/lib/db';",
    "import { db } from '@/lib/db';\n\nfunction ownerFrom(form: FormData) {\n  return String(form.get('userId'));\n}"
  );
  const got = await idor(files);
  assert.equal(got.length, 1, JSON.stringify(got) + '\n' + files['app/actions/posts.ts']);
});

test('an auth check inside a same-file helper protects the action that calls it', async () => {
  const withHelper = (helperBody) => {
    const files = action('updateBio(formData: FormData)',
      'const owner = await currentUserId();',
      "await db.user.updateMany({ where: { id: owner }, data: { bio: String(formData.get('bio')) } });");
    files['app/actions/posts.ts'] = files['app/actions/posts.ts'].replace(
      "import { db } from '@/lib/db';",
      `import { db } from '@/lib/db';\n\nasync function currentUserId() {\n${helperBody}\n}`
    );
    return files;
  };
  const checked = await scan(withHelper('  const { userId } = await verifySession();\n  return userId;'));
  assert.deepEqual(checked.findings.filter(f => f.ruleId === 'AUTH-004'), []);
  const route = checked.routes.find(r => r.path === 'updateBio()');
  assert.equal(route.auth, 'protected');
  assert.match(route.evidence, /currentUserId\(\)/);
  // A helper that checks nothing does not count.
  const unchecked = await scan(withHelper("  return 'anonymous';"));
  assert.equal(unchecked.findings.filter(f => f.ruleId === 'AUTH-004').length, 1);
});
