import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

// Handlers passed to a function of the project: withTeam(async (req) => { ... }), client.action(async () => { ... }).
// What that function does before it runs the handler decides, not its name.

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-wrapper-'));
  for (const [rel, content] of Object.entries({ 'package.json': '{"dependencies":{"next":"16.5.2"}}', ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return { route: res.routes[0], found: res.findings.filter(f => /^AUTH-00[124]$/.test(f.ruleId)) };
}

const ROUTE = (use, name = 'withTeam') => `import { ${name} } from '@/lib/wrap';
import { db } from '@/lib/db';
export const POST = ${use};
`;
const HANDLER = "async (req) => {\n  await db.post.create({ data: { title: 'x' } });\n  return Response.json({});\n}";
const route = (lib, use = `withTeam(${HANDLER})`, name) => scan({ 'app/api/posts/route.ts': ROUTE(use, name), 'lib/wrap.ts': "import { auth } from './auth';\n" + lib });
const is = async (state, ...args) => {
  const { route: r, found } = await route(...args);
  assert.equal(r.auth, state, JSON.stringify(r) + '\n' + args[0]);
  assert.equal(found.length, state === 'protected' ? 0 : 1);
  if (state === 'unknown') assert.equal(found[0].confidence, 'LOW');
  return r;
};
const wrap = (body) => `export function withTeam(handler) {\n  return async (req, ctx) => {\n    ${body}\n  };\n}\n`;
const REJECT = "const session = await auth();\n    if (!session?.user) return new Response('Unauthorized', { status: 401 });";

test('a wrapper that rejects before it runs the handler protects the route', async () => {
  const r = await is('protected', wrap(`${REJECT}\n    return handler(req, session);`));
  assert.match(r.evidence, /withTeam\(\) \(lib\/wrap\.ts\)/);
  await is('protected', wrap("const session = await auth();\n    if (!session) throw new Error('Unauthorized');\n    try { return await handler(req); } catch (e) { return new Response('x', { status: 500 }); }"));
  await is('protected', wrap("try {\n      const session = await auth();\n      if (!session) throw new Error('Unauthorized');\n      return await handler(req);\n    } catch (e) { return toResponse(e); }"));
  await is('protected', wrap("const session = await auth();\n    if (session) return handler(req);\n    return new Response('Unauthorized', { status: 401 });"));
  await is('protected', wrap("const session = await auth();\n    if (!session) { return new Response('Unauthorized', { status: 401 }); } else { return handler(req); }"));
  await is('protected', wrap("let session;\n    session = await auth();\n    if (!session) return new Response('Unauthorized', { status: 401 });\n    return handler(req);"));
  // arrow function with type parameters and a function return type
  await is('protected', `export const withTeam = <T extends { a: string; b?: number }, P = unknown>(\n  handler: Handler<T>\n): ((req: Request, p: P) => Promise<Response>) => {\n  return async (req: Request, p: P): Promise<Response> => {\n    ${REJECT}\n    return handler(req);\n  };\n};\n`);
});

test('a wrapper that checks in another function, or passes the handler on, is followed', async () => {
  await is('protected', wrap("await signedIn();\n    return handler(req);") + "async function signedIn() {\n  const session = await auth();\n  if (!session) throw new Error('Unauthorized');\n}\n");
  await is('protected', "export const withTeam = (handler) => log(async (req) => {\n  " + REJECT + "\n  return run(handler, req);\n});\n");
  // shared runner with the check passed as an argument
  const runner = `function run(handler, before, scope) {
  return async (req) => track(scope, async () => {
    if (before) {
      const result = await before(req);
      if (result instanceof Response) {
        flush();
        return result;
      }
    }
    return handler(req);
  });
}
async function signedIn(req) {
  let session;
  try { session = await auth(req.headers); } catch (error) { throw error; }
  if (!session?.user) {
    log('no session');
    return Response.json({ error: 'Unauthorized' }, { status: 401 });
  }
  return req;
}
async function member(req) {
  const result = await signedIn(req);
  if (result instanceof Response) return result;
  return result;
}
`;
  const scoped = (before) => runner + `export function withTeam(scope: string, handler: H): R;
export function withTeam(handler: H): R;
export function withTeam(scopeOrHandler: string | H, handler?: H): R {
  if (typeof scopeOrHandler === 'string') return run(handler, ${before}, scopeOrHandler);
  return run(scopeOrHandler, ${before});
}
`;
  await is('protected', scoped('signedIn'));
  await is('protected', scoped('member'), `withTeam('posts/create', ${HANDLER})`);
  await is('unprotected', scoped('undefined'));
  // the second parameter is the handler or the options, depending on the first
  const either = runner + `export function withTeam(scopeOrHandler, handlerOrOptions, options) {
  if (typeof scopeOrHandler === 'string') {
    return run(handlerOrOptions, signedIn, scopeOrHandler);
  }
  return run(scopeOrHandler, signedIn, handlerOrOptions);
}
`;
  await is('protected', either, `withTeam('posts/create', ${HANDLER})`);
  await is('protected', either);
  await is('protected', either.replace('function withTeam', 'function withUser') + 'export const withTeam = (scope, handler) => withUser(scope, async (req) => handler(req));\n', `withTeam('posts', ${HANDLER})`);
});

test('a wrapper that lets some requests through without a check is unknown, not protected', async () => {
  // a public path before the check
  const r = await is('unknown', wrap(`if (req.headers.get('x-public')) return handler(req);\n    ${REJECT}\n    return handler(req);`));
  assert.match(r.evidence, /withTeam\(\) \(lib\/wrap\.ts\)/);
  // the check runs in one branch only
  await is('unknown', wrap(`if (process.env.STRICT) {\n      ${REJECT}\n    }\n    return handler(req);`));
  // the anonymous caller gets the handler too
  await is('unknown', wrap("const session = await auth();\n    if (!session) return handler(req);\n    if (session.blocked) return new Response('no', { status: 403 });\n    return handler(req);"));
  // the route opts out
  await is('unknown', wrap(`${REJECT}\n    return handler(req);`), `withTeam(${HANDLER}, { auth: "none" })`);
});

test('a wrapper that never rejects an anonymous caller does not protect', async () => {
  await is('unprotected', wrap('return handler(req);'));
  await is('unprotected', wrap('const session = await auth();\n    return handler(req, session);'));
  await is('unprotected', wrap(`const response = await handler(req);\n    ${REJECT}\n    return response;`));
  await is('unprotected', wrap("try { return await handler(req); } catch (e) { return new Response('x', { status: 401 }); }"));
  await is('unprotected', wrap("if (!req.headers.get('content-type')) return new Response('x', { status: 400 });\n    return handler(req);"));
});

test('a wrapper that only seems to check does not protect', async () => {
  const user = "async function requireUser() {\n  const session = await auth();\n  if (!session) throw new Error('Unauthorized');\n}\n";
  for (const body of [
    'try { await requireUser(); return await handler(req); } catch (e) { return handler(req); }',
    "const session = await auth();\n    if (!session && !isPublic(req)) return new Response('x', { status: 401 });\n    return handler(req);",
    "const session = await auth();\n    if (!session && opts.required) return new Response('x', { status: 401 });\n    return handler(req);",
    'requireUser();\n    return handler(req);',
    "try { const session = await auth();\n    if (!session) throw new Error('x'); } finally { return handler(req); }",
    "const user = await getUser(await req.json());\n    if (!user) return new Response('x', { status: 404 });\n    return handler(req);",
    "const session = await auth();\n    return session ? handler(req, session) : handler(req);"
  ]) assert.notEqual((await route(wrap(body) + user)).route.auth, 'protected', body);
  // turns away whoever is signed in
  await is('unprotected', wrap("const session = await auth();\n    if (session) throw new Error('Already signed in');\n    return handler(req);"));
  await is('protected', wrap("const session = await auth();\n    return session ? handler(req, session) : new Response('Unauthorized', { status: 401 });"));
  await is('protected', wrap("const session = await auth();\n    const apiKey = await findKey(req);\n    if (!session && !apiKey) return new Response('x', { status: 401 });\n    return handler(req);"));
});

test('options with a handler, nested wrappers and named handlers', async () => {
  const byOptions = `export const withTeam = (params) => {\n  const { handler, audit } = params;\n  return async (req) => {\n    ${REJECT}\n    const run = () => handler({ req });\n    return run();\n  };\n};\n`;
  await is('protected', byOptions, `withTeam({ audit: true, handler: ${HANDLER} })`);
  await is('protected', wrap(`${REJECT}\n    return handler(req);`).replace('(handler)', '({ handler })'), `withTeam({ handler: ${HANDLER} })`);
  await is('protected', wrap(`${REJECT}\n    return handler(req);`) + "export const withLog = (handler) => async (req) => { log(req); return handler(req); };\n", `withLog(withTeam(${HANDLER}))`, 'withLog, withTeam');
  await is('protected', wrap(`${REJECT}\n    return handler(req);`), `withTeam(create);\nasync function create(req) {\n  await db.post.create({ data: { title: 'x' } });\n  return Response.json({});\n}`);
});

test('a wrapper written with another wrapper is followed', async () => {
  const outer = (inner) => wrap(inner).replace('withTeam', 'withUser') + "export const withTeam = (scope, handler) => withUser(async (req, session) => {\n  const other = mismatch(req);\n  if (other) return other;\n  try {\n    return await handler(req, session);\n  } catch (e) {\n    return new Response('x', { status: 400 });\n  }\n});\nfunction mismatch(req) { return req.a !== req.b ? new Response('x', { status: 403 }) : null; }\n";
  await is('protected', outer(`${REJECT}\n    return handler(req, session);`), `withTeam('posts', ${HANDLER})`);
  await is('unprotected', outer('return handler(req);'), `withTeam('posts', ${HANDLER})`);
  await is('unknown', outer(`if (req.open) return handler(req);\n    ${REJECT}\n    return handler(req);`), `withTeam('posts', ${HANDLER})`);
});

test('the clients of safe actions are followed to their .use() middleware', async () => {
  const action = (client) => `'use server';\nimport { ${client} } from '@/lib/wrap';\nimport { db } from '@/lib/db';\nexport const addPost = ${client}\n  .metadata({ name: 'addPost' })\n  .inputSchema(schema)\n  .action(async ({ parsedInput }) => {\n    await db.post.create({ data: parsedInput });\n  });\n`;
  const lib = `import { createSafeActionClient } from 'next-safe-action';
import { auth } from './auth';
const base = createSafeActionClient({ handleServerError(e) { return e.message; } }).use(async ({ next }) => { log(); return next({ ctx: {} }); });
export const actionClient = base;
export const memberClient = base.schema(z.string()).use(async ({ next, ctx }) => {
  const session = await auth();
  if (!session?.user) throw new Error('Unauthorized');
  return trace(() => next({ ctx: { session } }));
});
export const teamClient = memberClient.use(async ({ next }) => next({ ctx: { team: 1 } }));
export const looseClient = base.use(async ({ next }) => { const session = await auth(); return next({ ctx: { session } }); });
`;
  const state = async (client) => (await scan({ 'app/actions.ts': action(client), 'lib/wrap.ts': lib })).route.auth;
  assert.equal(await state('memberClient'), 'protected');
  assert.equal(await state('teamClient'), 'protected');
  assert.equal(await state('actionClient'), 'unprotected');
  assert.equal(await state('looseClient'), 'unprotected');
});

test('an exported action made by a wrapper is judged like a route', async () => {
  const files = (check) => ({
    'app/actions.ts': "'use server';\nimport { memberAction } from '../lib/user';\nimport { db } from '../lib/db';\nexport const addPost = memberAction(async (member, formData) => {\n  await db.post.create({ data: { title: 'x' } });\n});\n",
    'lib/user.ts': `import { auth } from './auth';\nexport function memberAction(fn) {\n  return async (...args) => {\n    const session = await auth();\n    ${check}\n    return fn(session?.user, ...args);\n  };\n}\n`
  });
  assert.equal((await scan(files("if (!session) throw new Error('Unauthorized');"))).route.auth, 'protected');
  assert.equal((await scan(files(''))).route.auth, 'unprotected');
});

test('a rate limit for anonymous callers is not an auth check', async () => {
  const limit = "const session = await auth();\n  if (!session?.user) {\n    const { success } = await limiter.limit(ip);\n    if (!success) {\n      throw new Error('Too many requests');\n    }\n  }";
  const inline = (body) => ({ 'app/api/posts/route.ts': `import { auth } from '@/lib/auth';\nimport { db } from '@/lib/db';\nexport async function POST(req) {\n  ${body}\n  await db.post.create({ data: { title: 'x' } });\n  return Response.json({});\n}\n` });
  assert.equal((await scan(inline(limit))).route.auth, 'unprotected');
  const helper = { ...inline("await gate(req);"), 'lib/gate.ts': `import { auth } from './auth';\nexport async function gate(req) {\n  ${limit}\n}\n` };
  helper['app/api/posts/route.ts'] = "import { gate } from '@/lib/gate';\n" + helper['app/api/posts/route.ts'];
  assert.equal((await scan(helper)).route.auth, 'unprotected');
  // every path of the branch rejects, or the caller has to show another credential
  for (const body of [
    limit.replace(/\n {2}\}$/, "\n    return new Response('Unauthorized', { status: 401 });\n  }"),
    "const session = await auth();\n  if (!session) {\n    if (isApi(req)) return new Response('x', { status: 401 });\n    redirect('/login');\n  }",
    "const session = await auth();\n  if (!session) {\n    const key = await findKey(req);\n    if (!key) return new Response('x', { status: 401 });\n  }",
    "const session = await auth();\n  if (!session) {\n    if (isApi(req)) { throw new ApiError(); } else { throw new PageError(); }\n  }"
  ]) assert.equal((await scan(inline(body))).route.auth, 'protected', body);
});

test('a request value compared with a secret of the environment is an auth check', async () => {
  const page = (cond, reject = "return res.status(401).json({ message: 'Unauthorized' });") => ({ 'pages/api/jobs/send.ts': `export default async function handle(req, res) {\n  const token = req.headers.authorization?.split(' ')[1];\n  if (${cond}) {\n    ${reject}\n  }\n  await db.post.create({ data: req.body });\n  res.json({});\n}\n` });
  const state = async (...a) => (await scan(page(...a))).route.auth;
  assert.equal(await state('!token || token !== process.env.INTERNAL_API_KEY'), 'protected');
  assert.equal(await state('!process.env.INTERNAL_API_KEY || token !== process.env.INTERNAL_API_KEY'), 'protected');
  assert.equal(await state('!token || token !== process.env.INTERNAL_API_KEY', "res.status(401).json({ message: 'Unauthorized' });\n    return;"), 'protected');
  assert.equal(await state('!token || process.env.CRON_SECRET != token'), 'protected');
  // no header and no secret configured: undefined !== undefined is false, so the request gets through
  for (const cond of ['token !== process.env.INTERNAL_API_KEY', 'process.env.CRON_SECRET != token']) {
    const { route } = await scan(page(cond));
    assert.equal(route.auth, 'unknown', cond);
    assert.match(route.evidence, /line 3 lets a request without a credential through while the secret is not set/);
  }
  assert.equal(await state("process.env.API_KEY !== 'x'"), 'unprotected');
  assert.equal(await state('process.env.API_KEY !== undefined'), 'unprotected');
  assert.equal(await state('token !== process.env.NODE_ENV'), 'unprotected');
  assert.equal(await state('token === process.env.INTERNAL_API_KEY'), 'unprotected');
  assert.equal(await state('token !== process.env.INTERNAL_API_KEY', "console.log('bad key');"), 'unprotected');
});
