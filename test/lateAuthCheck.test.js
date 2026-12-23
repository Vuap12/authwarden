import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { execFileSync } from 'child_process';
import { runScan } from '../src/index.js';

// An auth check that runs after the data is written protects nothing.

function tree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-late-'));
  for (const [rel, content] of Object.entries({ 'package.json': '{"dependencies":{"next":"16.5.2"}}', ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}
async function scan(files) {
  const dir = tree(files);
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return res;
}
const WRITE = "await db.post.create({ data: { title: 'x' } });";
const action = (...lines) => ({
  'app/actions.ts': ["'use server';", "import { requireUser } from '../lib/auth';", "import { whoami } from '../lib/user';", 'export async function save(formData) {', ...lines, '}', ''].join('\n'),
  'lib/user.ts': "import { auth } from './auth';\nexport async function whoami() {\n  const session = await auth();\n  if (!session) throw new Error('Unauthorized');\n  return session.user;\n}\n"
});
const status = async (files) => (await scan(files)).routes[0].auth;

test('a check after the write is reported, inline or through a helper', async () => {
  for (const check of ['await requireUser();', 'await whoami();', "const s = await auth();\nif (!s) throw new Error('x');"]) {
    const res = await scan(action(WRITE, check));
    assert.equal(res.routes[0].auth, 'unprotected', check);
    assert.match(res.routes[0].evidence, /runs after the database write on line 5/);
    const found = res.findings.filter(f => f.ruleId === 'AUTH-004');
    assert.equal(found.length, 1);
    assert.match(found[0].description, /runs after the database write on line 5/);
  }
  // session read first, tested too late
  assert.equal(await status(action('const s = await auth();', WRITE, "if (!s) throw new Error('x');")), 'unprotected');
  for (const write of ['await db.insert(posts).values({ a: 1 });', "await supabase.from('posts').delete().eq('id', 1);", 'await prisma.post.updateMany({ data: {} });']) {
    assert.equal(await status(action(write, 'await requireUser();')), 'unprotected', write);
  }
});

test('Route Handlers, Pages Router and Express handlers are held to the same order', async () => {
  const route = (await scan({ 'app/api/posts/route.ts': `export async function POST(req) {\n  ${WRITE}\n  await requireUser();\n  return Response.json({});\n}\n` }));
  assert.equal(route.routes[0].auth, 'unprotected');
  assert.equal(route.findings.filter(f => f.ruleId === 'AUTH-002').length, 1);
  assert.equal(await status({ 'pages/api/posts.ts': `export default async function handler(req, res) {\n  ${WRITE}\n  await requireUser(req);\n  res.json({});\n}\n` }), 'unprotected');
  assert.equal(await status({ 'app.js': `const express = require('express');\nconst app = express();\napp.post('/posts', async (req, res) => {\n  ${WRITE}\n  await requireUser(req);\n  res.json({});\n});\n` }), 'unprotected');
});

test('a check that runs before the write still protects', async () => {
  const ok = [
    ['await requireUser();', WRITE],
    ['await whoami();', WRITE],
    // the arguments are evaluated before the write
    ['await db.post.create({ data: { authorId: (await requireUser()).id } });'],
    ['await db.insert(posts)', '  .values({ authorId: (await requireUser()).id });'],
    // a second check after the write changes nothing
    ['await requireUser();', WRITE, 'await requireUser();'],
    ['try {', 'await whoami();', WRITE, '} catch {', "return { error: 'x' };", '}'],
    ["const s = await auth();", 'if (s) {', WRITE, 'return { ok: true };', '}', "throw new Error('Unauthorized');"],
    // a function that writes, declared first and called after the check
    [`const write = async () => { ${WRITE} };`, 'await requireUser();', 'await write();'],
    [`const write = () => db.post.create({ data: {} });`, 'await requireUser();', 'await write();'],
    // not writes to the database, or bookkeeping that belongs before the check
    ['const supabase = await createClient();', 'const h = crypto.createHash("md5").update("x");', 'await requireUser();', WRITE],
    ['cookies().delete("x");', 'await requireUser();', WRITE],
    ['await db.auditLog.create({ data: {} });', 'await requireUser();', WRITE],
    ['await db.rateLimit.upsert({ where: {} });', 'await requireUser();', WRITE]
  ];
  for (const lines of ok) assert.equal(await status(action(...lines)), 'protected', lines.join(' | '));
});

test('the routes summary counts Proxy-only routes apart from protected ones', () => {
  const handler = `export async function POST(req) {\n  ${WRITE}\n  return Response.json({});\n}\n`;
  const dir = tree({
    'proxy.ts': "import { getToken } from 'next-auth/jwt';\nexport async function proxy(req) {\n  const token = await getToken({ req });\n  if (!token) return NextResponse.redirect(new URL('/login', req.url));\n  return NextResponse.next();\n}\nexport const config = { matcher: ['/api/:path*'] };\n",
    'app/api/a/route.ts': handler,
    'app/api/b/route.ts': handler.replace(WRITE, `await requireUser();\n  ${WRITE}`)
  });
  const run = (...args) => execFileSync(process.execPath, [path.resolve('bin/authwarden.js'), 'routes', dir, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
  assert.match(run(), /2 route\(s\), 1 protected, 1 Proxy only, 0 without detected auth, 0 unknown/);
  // The JSON keeps its shape: auth stays "protected", with proxyOnly next to it
  const json = JSON.parse(run('--format', 'json'));
  assert.deepEqual([json.summary.protected, json.summary.proxyOnly], [2, 1]);
  fs.rmSync(dir, { recursive: true, force: true });
});
