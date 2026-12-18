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
  assert.match(f.description, /`userId`, an argument of this Server Action/);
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
