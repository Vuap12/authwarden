import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

// Checks written in the handler itself that some anonymous requests get past.

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-inline-'));
  for (const [rel, content] of Object.entries({ 'package.json': '{"dependencies":{"next":"16.5.2"}}', ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return { routes: res.routes, route: res.routes[0], found: res.findings.filter(f => /^AUTH-00[124]$/.test(f.ruleId)) };
}
const AUTH = "import { cookies } from 'next/headers';\nexport async function auth() { return verify((await cookies()).get('s')); }\nexport async function requireUser() {\n  const s = await auth();\n  if (!s) throw new Error('Unauthorized');\n  return s;\n}\n";
const WRITE = "await db.post.create({ data: { title: 'x' } });";
const S = 'const session = await auth();';
const NO = "return new Response('x', { status: 401 });";
const inline = (body) => scan({ 'lib/auth.ts': AUTH, 'app/api/posts/route.ts': `import { auth, requireUser } from '@/lib/auth';\nimport { db } from '@/lib/db';\nexport async function POST(req) {\n  ${body}\n  return Response.json({});\n}\n` });
const is = async (state, body, evidence) => {
  const { route, found } = await inline(body);
  assert.equal(route.auth, state, body + '\n' + route.evidence);
  if (evidence) assert.match(route.evidence, evidence);
  assert.equal(found.length, state === 'protected' ? 0 : 1);
  if (state === 'unknown') assert.equal(found[0].confidence, 'LOW');
};

test('a check behind a second condition does not cover every anonymous caller', async () => {
  for (const cond of ['!session && opts.required', '!session && !isPublic(req)', "process.env.NODE_ENV === 'production' && !session", '!session && !opts.skipAuth', "session && session.user.role !== 'admin'"]) {
    await is('unknown', `${S}\n  if (${cond}) ${NO}\n  ${WRITE}`, /line 5 applies only under a further condition/);
  }
});

test('conditions that every anonymous caller meets still protect', async () => {
  for (const cond of ['!session && !apiKey', '!session || !session.user', '!session || (session.user.banned && x)', '!session?.user && !(await verifyToken(req))', "post.authorId !== session?.user?.id && !isAdmin(session?.user)", "!session || (session.user.role !== 'admin' && session.user.id !== post.authorId)", '(!session)']) {
    await is('protected', `${S}\n  const apiKey = await findKey(req);\n  if (${cond}) ${NO}\n  ${WRITE}`);
  }
  // a second check next to the weak one
  await is('protected', `${S}\n  if (!session) ${NO}\n  if (session && session.user.role !== 'admin') ${NO}\n  ${WRITE}`);
});

test('a check that is not awaited does not protect', async () => {
  await is('unprotected', `requireUser();\n  ${WRITE}`, /requireUser\(\) is not awaited/);
  await is('unprotected', `void requireUser();\n  ${WRITE}`);
  await is('protected', `await requireUser();\n  ${WRITE}`);
});

test('a write in catch or finally runs when the check has failed', async () => {
  await is('unprotected', `try { await requireUser(); } catch (e) { ${WRITE} }`);
  await is('unknown', `try { ${S}\n  if (!session) throw new Error('x'); } catch (e) { ${WRITE}\n  throw e; }`, /line 5 runs in a catch or finally block/);
  await is('unknown', `try { ${S}\n  if (!session) throw new Error('x'); } finally { ${WRITE} }`);
  await is('protected', `await requireUser();\n  try { await send(); } catch (e) { ${WRITE} }`);
  await is('protected', `try { ${S}\n  if (!session) ${NO}\n  await send(); } catch (e) { ${WRITE} }`);
  await is('protected', "try { await requireUser(); await db.post.create({ data: {} }); } catch (e) { await db.errorLog.create({ data: {} }); return new Response('x', { status: 500 }); }");
});

test('Express handlers and Server Actions get the same treatment', async () => {
  const app = (body) => scan({ 'app.js': `const express = require('express');\nconst app = express();\napp.post('/posts', async (req, res) => {\n  ${body}\n  await db.post.create({ data: req.body });\n  res.json({});\n});\n` });
  assert.equal((await app('if (!req.user) return res.status(401).end();')).route.auth, 'protected');
  const { route, found } = await app('if (!req.user && settings.private) return res.status(401).end();');
  assert.equal(route.auth, 'unknown');
  assert.equal(found[0].confidence, 'LOW');
  assert.doesNotMatch(found[0].description, /middleware \(\)/);
  const action = await scan({ 'lib/auth.ts': AUTH, 'app/actions.ts': `'use server';\nimport { auth } from '@/lib/auth';\nexport async function addPost() {\n  ${S}\n  if (!session && process.env.STRICT) throw new Error('x');\n  ${WRITE}\n}\n` });
  assert.equal(action.route.auth, 'unknown');
});

const PAGES = (body, lib) => ({
  'lib/wrap.ts': `import { auth } from './auth';\nexport function withTeam(handler) {\n  return async (req, res) => {\n    const session = await auth(req);\n    ${lib}\n    await handler(req, res);\n  };\n}\n`,
  'pages/api/posts.ts': `import { withTeam } from '@/lib/wrap';\nconst getHandler = withTeam(async (req, res) => {\n  res.json(await db.post.findMany());\n});\nconst postHandler = withTeam(async (req, res) => {\n  await db.post.create({ data: req.body });\n  res.json({});\n});\nasync function openHandler(req, res) {\n  await db.post.create({ data: req.body });\n  res.json({});\n}\nasync function ownHandler(req, res) {\n  const session = await getServerSession(req, res, authOptions);\n  if (!session) return res.status(401).end();\n  await db.post.create({ data: req.body });\n  res.json({});\n}\nexport default async function handle(req, res) {\n  ${body}\n}\n`
});
const REJECT = 'if (!session) { res.status(401).end(); return; }';
const states = async (body, lib = REJECT) => Object.fromEntries((await scan(PAGES(body, lib))).routes.map(r => [r.method, r.auth]));

test('wrapped handlers that a default export dispatches to are followed', async () => {
  const byMethod = "if (req.method === 'GET') {\n    return getHandler(req, res);\n  }\n  if (req.method === 'POST') return postHandler(req, res);\n  return res.status(405).end();";
  assert.deepEqual(await states(byMethod), { GET: 'protected', POST: 'protected' });
  assert.deepEqual(await states(byMethod, ''), { GET: 'unprotected', POST: 'unprotected' });
  assert.deepEqual(await states(byMethod, 'if (!session && opts.strict) { res.status(401).end(); return; }'), { GET: 'unknown', POST: 'unknown' });
  assert.deepEqual(await states("switch (req.method) {\n    case 'GET': return getHandler(req, res);\n    case 'POST': return openHandler(req, res);\n    default: return res.status(405).end();\n  }"), { GET: 'protected', POST: 'unprotected' });
  assert.deepEqual(await states("if (req.method === 'POST') return ownHandler(req, res);\n  return res.status(405).end();"), { POST: 'protected' });
  assert.deepEqual(await states("if (req.method !== 'POST') return res.status(405).end();\n  return postHandler(req, res);"), { POST: 'protected' });
  assert.deepEqual(await states("if (req.method !== 'POST') return res.status(405).end();\n  await db.post.deleteMany();\n  return postHandler(req, res);"), { POST: 'unprotected' });
});

test('the error a guard returns is followed to the return of the caller', async () => {
  const guard = (lib, use) => scan({ 'lib/auth.ts': AUTH, 'lib/look.ts': `import { auth } from './auth';\nexport async function look(req) {\n  ${lib}\n  return { user: 1 };\n}\n`, 'app/api/posts/route.ts': `import { look } from '@/lib/look';\nexport async function POST(req) {\n  const result = await look(req);\n  ${use}\n  ${WRITE}\n  return Response.json({});\n}\n` });
  const LIB = `${S}\n  if (!session) return { status: 401, error: 'Unauthorized' };`;
  for (const use of ['if (result.error) return Response.json(result);', "if ('error' in result) return Response.json(result);", 'if (isAuthError(result)) {\n    log();\n    return Response.json(result);\n  }']) {
    assert.equal((await guard(LIB, use)).route.auth, 'protected', use);
    assert.equal((await guard('const x = 1;', use)).route.auth, 'unprotected', use);
    assert.notEqual((await guard('if (isPublic(req)) return null;\n  ' + LIB, use)).route.auth, 'protected', use);
  }
  assert.equal((await guard(LIB, 'if (result.error) console.log(result);')).route.auth, 'unprotected');
  // an earlier refusal for another reason is no way through
  assert.equal((await guard("if (!req.body) return { status: 400, error: 'Empty' };\n  " + LIB, 'if (result.error) return Response.json(result);')).route.auth, 'protected');
});

test('starting an OAuth or SAML sign-in is not an auth check', async () => {
  await is('unprotected', `const { redirect_url } = await oauthController.authorize(await req.json());\n  ${WRITE}`);
  await is('protected', `await authorize(req);\n  ${WRITE}`);
});

function withLib(lib, body) { return scan({ 'lib/auth.ts': AUTH, 'lib/look.ts': `import { auth } from './auth';\n${lib}\n`, 'app/api/posts/route.ts': `import { look } from '@/lib/look';\nexport async function POST(req) {\n  ${body}\n  ${WRITE}\n  return Response.json({});\n}\n` }); }

test('a helper that compares the request with a secret is an auth check when its answer is used', async () => {
  const lib = 'function same(a, b) { return a === b; }\nexport async function look(req) {\n  if (!process.env.CRON_SECRET) return false;\n  const ok = secureCompare(req.headers.get("authorization"), `Bearer ${process.env.CRON_SECRET}`);\n  return ok;\n}';
  for (const use of [`if (!(await look(req))) ${NO}`, `if (!look(req)) {\n    log();\n    ${NO}\n  }`, `const ok = await look(req);\n  if (!ok) ${NO}`]) assert.equal((await withLib(lib, use)).route.auth, 'protected', use);
  for (const use of ['await look(req);', 'if (!(await look(req))) console.log(1);', `if (await look(req)) ${NO}`]) assert.equal((await withLib(lib, use)).route.auth, 'unprotected', use);
  assert.equal((await withLib('export function look(req) {\n  return req.query.tab === process.env.DEFAULT_TAB;\n}', `if (!look(req)) ${NO}`)).route.auth, 'unprotected');
});

test('a bearer secret in a template or a variable counts', async () => {
  await is('protected', 'const h = req.headers.get("authorization");\n  const secret = process.env.CRON_SECRET;\n  if (!secret || h !== `Bearer ${secret}`) ' + NO + `\n  ${WRITE}`);
  await is('protected', 'const h = req.headers.get("authorization");\n  if (!process.env.CRON_SECRET || h !== `Bearer ${process.env.CRON_SECRET}`) ' + NO + `\n  ${WRITE}`);
  await is('protected', 'if (req.headers.get("authorization") !== `Bearer ${env.CRON_SECRET}`) ' + NO + `\n  ${WRITE}`);
  // no secret configured: open to everyone
  assert.notEqual((await inline('const secret = process.env.CRON_SECRET;\n  if (secret && req.headers.get("authorization") !== `Bearer ${secret}`) ' + NO + `\n  ${WRITE}`)).route.auth, 'protected');
  assert.equal((await withLib('export function look(req) {\n  if (!process.env.API_SECRET) return true;\n  return safeCompare(req.headers.get("x"), process.env.API_SECRET);\n}', `if (!look(req)) ${NO}`)).route.auth, 'unprotected');
  const { route } = await inline('const h = req.headers.get("x-key");\n  const secret = process.env.CRON_SECRET;\n  if (secret && h !== `Bearer ${secret}`) ' + NO + `\n  ${WRITE}`);
  assert.notEqual(route.auth, 'protected');
});

test('a session a helper looks up from a cookie is the caller', async () => {
  const lib = 'export async function look(req) {\n  const token = parse(req.headers.cookie)["sid"];\n  if (!token) return null;\n  const session = await redis.get(`session:${token}`);\n  return session;\n}';
  assert.equal((await withLib(lib, `const s = await look(req);\n  if (!s) ${NO}`)).route.auth, 'protected');
  assert.equal((await withLib(lib, 'const s = await look(req);')).route.auth, 'unprotected');
  assert.equal((await withLib('export async function look(req) {\n  const theme = req.cookies.get("theme");\n  return theme;\n}', `const s = await look(req);\n  if (!s) ${NO}`)).route.auth, 'unprotected');
});

test('a helper that checks only some requests makes the route unknown', async () => {
  const lib = "export async function look(req, options) {\n  let auth = null;\n  let error;\n  if (!options?.skipAuth && !error) {\n    auth = await checkAuth(req);\n    if (!auth) {\n      error = () => unauthorized();\n    }\n  }\n  return { auth, error };\n}";
  const { route, found } = await withLib(lib, 'const { auth, error } = await look(req);\n  if (error) return error();');
  assert.equal(route.auth, 'unknown');
  assert.match(route.evidence, /look\(\) \(lib\/look\.ts\)/);
  assert.equal(found[0].confidence, 'LOW');
  assert.equal((await withLib(lib, 'const { auth } = await look(req);')).route.auth, 'unprotected');
  assert.equal((await withLib(lib, 'const { error } = await look(req, { skipAuth: true });\n  if (error) return error();')).route.auth, 'unprotected');
  assert.equal((await withLib(lib.replace('error = () => unauthorized();', 'log();'), 'const { auth, error } = await look(req);\n  if (error) return error();')).route.auth, 'unprotected');
});

test('a comparison with a secret that may not be set makes the route unknown', async () => {
  const use = (cond) => `const token = req.headers.authorization;\n  if (${cond}) ${NO}\n  ${WRITE}`;
  const { route, found } = await inline(use('token !== process.env.API_KEY'));
  assert.equal(route.auth, 'unknown');
  assert.equal(found[0].confidence, 'LOW');
  await is('protected', use('!token || token !== process.env.API_KEY'));
  // the expected text is "Bearer undefined", which anyone can send
  for (const cond of ['token !== `Bearer ${process.env.API_KEY}`', '!token || token !== `Bearer ${process.env.API_KEY}`']) {
    const { route: r } = await inline(use(cond));
    assert.equal(r.auth, 'unknown', cond);
    assert.match(r.evidence, /line 5 accepts "Bearer undefined" while the secret is not set/);
  }
  await is('protected', use('!process.env.API_KEY || token !== `Bearer ${process.env.API_KEY}`'));
  await is('protected', `if (req.headers.get('x-key') !== process.env.API_KEY) ${NO}\n  ${WRITE}`);
});

test('a second condition next to a direct auth call makes the route unknown', async () => {
  for (const cond of ['!(await auth()) && settings.private', 'settings.private && !(await auth())', '!(await getServerSession(options)) && settings.private', '!(await auth())?.user && !isPublic(req)']) {
    const { route, found } = await inline(`if (${cond}) ${NO}\n  ${WRITE}`);
    assert.equal(route.auth, 'unknown', cond);
    assert.equal(found[0].confidence, 'LOW', cond);
  }
  for (const cond of ['!(await auth())', '!(await auth()) && !(await getApiKey(req))', '!(await auth()) && !apiKey', '!(await auth()) || settings.closed']) {
    await is('protected', `if (${cond}) ${NO}\n  ${WRITE}`);
  }
});

test('a helper that accepts "Bearer undefined" makes the route unknown', async () => {
  const lib = (guard) => `export function look(req) {\n  ${guard}return req.headers.get("authorization") === \`Bearer \${process.env.CRON_SECRET}\`;\n}`;
  assert.equal((await withLib(lib(''), `if (!look(req)) ${NO}`)).route.auth, 'unknown');
  assert.equal((await withLib(lib('if (!process.env.CRON_SECRET) return false;\n  '), `if (!look(req)) ${NO}`)).route.auth, 'protected');
  assert.equal((await withLib(lib(''), 'look(req);')).route.auth, 'unprotected');
});

test('a check that runs only sometimes makes the route unknown', async () => {
  const CHECK = `const s = await auth();\n    if (!s) ${NO}`;
  for (const cond of ["process.env.VERCEL === '1'", '!process.env.DISABLE_AUTH', 'process.env.API_KEY', 'settings.private', '!isPublic(req)']) {
    for (const body of [`if (${cond}) await requireUser();`, `if (${cond}) {\n    ${CHECK}\n  }`]) {
      const { route, found } = await inline(`${body}\n  ${WRITE}`);
      assert.equal(route.auth, 'unknown', body);
      assert.match(route.evidence, /applies only under a further condition/);
      assert.equal(found[0].confidence, 'LOW', body);
    }
  }
  for (const body of [
    `if (process.env.NODE_ENV !== 'development') await requireUser();\n  ${WRITE}`,
    `if (req.method !== 'GET') await requireUser();\n  ${WRITE}`,
    `if (settings.save) {\n    await requireUser();\n    ${WRITE}\n  }`,
    `if (admin) await requireAdmin();\n  else await requireUser();\n  ${WRITE}`,
    `await requireUser();\n  if (settings.strict) await requireAdmin();\n  ${WRITE}`,
    `const key = req.headers.get('x-api-key');\n  if (!key) await requireUser();\n  else await verifyApiKey(key);\n  ${WRITE}`
  ]) await is('protected', body);
});
