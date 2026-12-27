import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

const L = (...l) => l.join('\n') + '\n';

async function scan(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-pf-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content);
    }
    return await runScan(dir, {});
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const route = (r, method, p) => r.routes.find(x => x.method === method && x.path === p);
const count = (r, id) => r.findings.filter(f => f.ruleId === id).length;

// ───────────── Next.js Pages Router ─────────────

test('Pages Router: an API route without auth is inventoried and reported', async () => {
  const r = await scan({ 'pages/api/admin/users.ts': L(
    'export default async function handler(req, res) {',
    "  if (req.method === 'DELETE') { await db.user.deleteMany(); return res.json({ ok: true }); }",
    '  res.json(await db.user.findMany());',
    '}') });
  assert.equal(route(r, 'DELETE', '/api/admin/users')?.auth, 'unprotected');
  assert.equal(route(r, 'GET', '/api/admin/users')?.auth, 'unprotected');
  assert.ok(count(r, 'AUTH-001') >= 1);
});

test('Pages Router: index files, src/pages and dynamic segments map to their URL', async () => {
  const r = await scan({
    'src/pages/api/orders/index.js': L('export default function handler(req, res) { res.json([]); }'),
    'src/pages/api/orders/[id].js': L('export default function handler(req, res) { res.json({}); }')
  });
  assert.ok(route(r, 'ANY', '/api/orders'));
  assert.ok(route(r, 'ANY', '/api/orders/[id]'));
});

test('Pages Router: a session check in the handler or an auth wrapper protects the route', async () => {
  const r = await scan({
    'pages/api/admin/a.ts': L(
      'export default async function handler(req, res) {',
      '  const session = await getServerSession(req, res, authOptions);',
      '  if (!session) return res.status(401).end();',
      '  res.json(await db.stats());',
      '}'),
    'pages/api/admin/b.ts': L('async function handler(req, res) { res.json(await db.stats()); }', 'export default withApiAuthRequired(handler);'),
    'pages/api/admin/c.ts': L('async function handler(req, res) { res.json(await db.stats()); }', 'export default handler;')
  });
  assert.equal(route(r, 'ANY', '/api/admin/a')?.auth, 'protected');
  assert.equal(route(r, 'ANY', '/api/admin/b')?.auth, 'protected');
  assert.equal(route(r, 'ANY', '/api/admin/c')?.auth, 'unprotected');
});

test('Pages Router: middleware with a matcher covers pages/api routes', async () => {
  const r = await scan({
    'middleware.ts': L("import { getToken } from 'next-auth/jwt';", 'export async function middleware(req) {', '  const t = await getToken({ req });', "  if (!t) return Response.redirect(new URL('/login', req.url));", '}', "export const config = { matcher: ['/api/admin/:path*'] };"),
    'pages/api/admin/users.ts': L('export default function handler(req, res) { res.json([]); }')
  });
  assert.equal(route(r, 'ANY', '/api/admin/users')?.auth, 'protected');
});

// ───────────── Flask ─────────────

test('Flask: @app.route with methods yields one route per method', async () => {
  const r = await scan({ 'app.py': L(
    'from flask import Flask',
    'app = Flask(__name__)',
    "@app.route('/admin/users/<int:uid>', methods=['POST', 'DELETE'])",
    'def remove(uid):',
    '    db.remove(uid)',
    "@app.route('/health')",
    'def health():',
    "    return 'ok'") });
  assert.equal(route(r, 'POST', '/admin/users/<int:uid>')?.auth, 'unprotected');
  assert.equal(route(r, 'DELETE', '/admin/users/<int:uid>')?.framework, 'Flask');
  assert.ok(route(r, 'GET', '/health'));
  assert.ok(count(r, 'AUTH-001') >= 1);
});

test('Flask: url_prefix given at register_blueprint() is part of the path', async () => {
  const auth = name => L(
    'from flask import Blueprint',
    `${name} = Blueprint('auth', __name__)`,
    `@${name}.route('/login')`,
    'def login():',
    "    return 'x'");
  const main = (...lines) => L('from flask import Flask', ...lines);

  // declared and registered in the same file
  const same = await scan({ 'app.py': main('app = Flask(__name__)', auth('auth_bp'), "app.register_blueprint(auth_bp, url_prefix='/auth')") });
  assert.deepEqual(same.routes.map(r => r.path), ['/auth/login']);

  // imported under the name used in its own module
  const imported = await scan({
    'main.py': main('from auth import auth_bp', 'app = Flask(__name__)', "app.register_blueprint(auth_bp, url_prefix='/auth')"),
    'auth.py': auth('auth_bp') });
  assert.deepEqual(imported.routes.map(r => r.path), ['/auth/login']);

  // imported under an alias, from a variable whose name does not say "blueprint"
  const aliased = await scan({
    'app/__init__.py': main('from .auth import auth as auth_blueprint', 'app = Flask(__name__)', "app.register_blueprint(auth_blueprint, url_prefix='/auth')"),
    'app/auth.py': auth('auth') });
  assert.deepEqual(aliased.routes.map(r => r.path), ['/auth/login']);
});

test('Flask: url_prefix given at register_blueprint() replaces the one of the Blueprint', async () => {
  const blueprint = L(
    'from flask import Blueprint',
    "auth_bp = Blueprint('auth', __name__, url_prefix='/old')",
    "@auth_bp.route('/login')",
    'def login():',
    "    return 'x'");
  const registered = async args => (await scan({
    'main.py': L('from flask import Flask', 'from auth import auth_bp', 'app = Flask(__name__)', `app.register_blueprint(${args})`),
    'auth.py': blueprint })).routes.map(r => r.path);
  assert.deepEqual(await registered("auth_bp, url_prefix='/auth'"), ['/auth/login']);
  assert.deepEqual(await registered('auth_bp'), ['/old/login']);
});

test('Flask: @login_required under @app.route protects the route', async () => {
  const r = await scan({ 'app.py': L(
    'from flask import Flask',
    'app = Flask(__name__)',
    "@app.route('/admin/users', methods=['POST'])",
    '@login_required',
    'def create():',
    '    db.add()') });
  assert.equal(route(r, 'POST', '/admin/users')?.auth, 'protected');
});

test('Flask: blueprint url_prefix is applied, and a rejecting before_request protects the blueprint', async () => {
  const r = await scan({
    'views/admin.py': L(
      'from flask import Blueprint, abort',
      "admin = Blueprint('admin', __name__, url_prefix='/admin')",
      '@admin.before_request',
      'def check():',
      '    if not current_user.is_authenticated:',
      '        abort(401)',
      "@admin.route('/users', methods=['DELETE'])",
      'def rm():',
      '    db.rm()'),
    'views/shop.py': L(
      'from flask import Blueprint',
      "shop = Blueprint('shop', __name__, url_prefix='/shop')",
      '@shop.before_request',
      'def track():',
      '    stats.hit()',
      "@shop.route('/admin/export')",
      'def export():',
      '    return db.dump()')
  });
  assert.equal(route(r, 'DELETE', '/admin/users')?.auth, 'protected');
  assert.equal(route(r, 'GET', '/shop/admin/export')?.auth, 'unprotected');
});

test('Flask / FastAPI: a router imported from another module is recognised, with its prefix', async () => {
  const r = await scan({
    'app/main/__init__.py': L('from flask import Blueprint', "bp = Blueprint('main', __name__)", 'from app.main import routes'),
    'app/main/routes.py': L(
      'from flask_login import login_required',
      'from app.main import bp',
      "@bp.route('/', methods=['GET', 'POST'])",
      "@bp.route('/index', methods=['GET', 'POST'])",
      '@login_required',
      'def index():',
      '    pass',
      "@bp.route('/admin/purge', methods=['POST'])",
      'def purge():',
      '    db.purge()'),
    'api/deps.py': L('from fastapi import APIRouter', 'router = APIRouter(prefix="/items")'),
    'api/items.py': L('from api.deps import router', '@router.delete("/{id}")', 'def rm(id: int):', '    pass')
  });
  assert.equal(route(r, 'POST', '/index')?.auth, 'protected');
  assert.equal(route(r, 'GET', '/')?.auth, 'protected');
  assert.equal(route(r, 'POST', '/admin/purge')?.auth, 'unprotected');
  assert.equal(route(r, 'POST', '/admin/purge')?.framework, 'Flask');
  assert.ok(route(r, 'DELETE', '/items/{id}'));
});

test('Pages Router: a method branch that delegates to an imported handler is judged by that handler', async () => {
  const r = await scan({
    'pages/api/comment.ts': L(
      "import fetchComment from '../../lib/fetchComment';",
      "import { deleteComment } from '../../lib/deleteComment';",
      'export default async function handler(req, res) {',
      '  switch (req.method) {',
      "    case 'GET':",
      '      return fetchComment(req, res);',
      "    case 'DELETE':",
      '      return deleteComment(req, res);',
      '    default:',
      '      return res.status(405).end();',
      '  }',
      '}'),
    'lib/fetchComment.ts': L('export default async function fetchComment(req, res) {', '  res.json(await redis.lrange(1));', '}'),
    'lib/deleteComment.ts': L(
      'export async function deleteComment(req, res) {',
      '  const user = await getUser(req.headers.authorization);',
      '  if (!user) return res.status(401).end();',
      '  await redis.lrem(req.body.id);',
      '}')
  });
  assert.equal(route(r, 'GET', '/api/comment')?.auth, 'unprotected');
  assert.equal(route(r, 'DELETE', '/api/comment')?.auth, 'protected');
  assert.match(route(r, 'DELETE', '/api/comment')?.evidence, /lib\/deleteComment\.ts/);
  assert.equal(count(r, 'AUTH-002'), 0);
});

test('Express: restrictTo(role) style middleware is recognised as a guard', async () => {
  const r = await scan({ 'src/app.js': L(
    "app.delete('/admin/users/:id', protect, restrictTo('admin'), (req, res) => res.end());",
    "app.get('/admin/users/:id/edit', loadUser, andRestrictToSelf, (req, res) => res.end());") });
  assert.equal(route(r, 'DELETE', '/admin/users/:id')?.auth, 'protected');
  assert.equal(route(r, 'GET', '/admin/users/:id/edit')?.auth, 'protected');
});

test('a typed identity variable (const user: User = await getUser(token)) is followed into its check', async () => {
  const r = await scan({ 'app/api/admin/users/route.ts': L(
    'export async function DELETE(req: Request) {',
    "  const user: User | null = await getUser(req.headers.get('authorization'));",
    '  if (!user) return new Response(null, { status: 401 });',
    '  await db.user.deleteMany();',
    '  return Response.json({ ok: true });',
    '}') });
  assert.equal(route(r, 'DELETE', '/api/admin/users')?.auth, 'protected');
});

test('Express routes in .cjs files are inventoried', async () => {
  const r = await scan({ 'src/app.cjs': L("app.delete('/admin/users/:id', (req, res) => res.end());") });
  assert.equal(route(r, 'DELETE', '/admin/users/:id')?.auth, 'unprotected');
});

test('Express: router.route() chain calls with only a guard (Juice Shop server.ts) are protected', async () => {
  const r = await scan({ 'server.ts': L(
    "app.route('/api/Users/:id')",
    '  .get(security.isAuthorized())',
    '  .put(security.denyAll())',
    '  .delete(security.denyAll())') });
  assert.equal(route(r, 'GET', '/api/Users/:id')?.auth, 'protected');
  assert.equal(route(r, 'DELETE', '/api/Users/:id')?.auth, 'protected');
});
