import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

async function scan(files, options = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-mut-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
      fs.writeFileSync(path.join(dir, rel), content);
    }
    return await runScan(dir, { untrusted: true, ...options });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
const ids = (res, rule) => res.findings.filter(f => f.ruleId === rule);

test('AUTH-002: Express and Fastify mutating routes without auth are reported', async () => {
  const res = await scan({
    'app.js': `const express = require('express');
const app = express();
app.delete('/users/:id', async (req, res) => { res.end(); });
app.patch('/profile', async (req, res) => { res.end(); });
app.get('/users', async (req, res) => { res.end(); });
`,
    'server.js': `const fastify = require('fastify')();
fastify.post('/orders', async (request, reply) => ({}));
`
  });
  const found = ids(res, 'AUTH-002');
  assert.deepEqual(found.map(f => `${f.file}:${f.line}`).sort(), ['app.js:3', 'app.js:4', 'server.js:2']);
  assert.ok(found.every(f => f.severity === 'HIGH'));
});

test('AUTH-002: protected, public-by-design and client-side calls are not reported', async () => {
  const res = await scan({
    'app.js': `const express = require('express');
const { requireAuth } = require('./mw');
const app = express();
app.post('/login', (req, res) => res.end());
app.post('/webhooks/stripe', (req, res) => res.end());
app.post('/auth/refresh', (req, res) => res.end());
app.post('/orders', requireAuth, (req, res) => res.end());
app.delete('/orders/:id', (req, res) => { if (!req.user) return res.status(401).end(); res.end(); });
`,
    'guarded.js': `const express = require('express');
const { requireAuth } = require('./mw');
const router = express.Router();
router.use(requireAuth);
router.put('/things/:id', (req, res) => res.end());
`,
    'resources/js/Pages/Users.jsx': `import { router } from '@inertiajs/react';
export function save(form) { router.post('/users', form); }
`
  }, { ignoreRules: ['AUTH-006'] });
  assert.deepEqual(ids(res, 'AUTH-002'), []);
});

test('AUTH-002: middleware that is not recognised as auth gives a MEDIUM, low-confidence hint', async () => {
  const res = await scan({
    'app.js': `const express = require('express');
const app = express();
app.post('/orders', checkThing, (req, res) => res.end());
`
  });
  const [f] = ids(res, 'AUTH-002');
  assert.equal(f.severity, 'MEDIUM');
  assert.equal(f.confidence, 'LOW');
  assert.match(f.description, /checkThing/);
});

test('AUTH-002: FastAPI and Flask mutating routes without auth are reported', async () => {
  const res = await scan({
    'main.py': `from fastapi import FastAPI, Depends
app = FastAPI()

@app.delete("/users/{user_id}")
async def delete_user(user_id: int):
    return {}

@app.post("/items")
async def create_item(user=Depends(get_current_user)):
    return {}

@app.post("/login")
async def login():
    return {}
`,
    'web.py': `from flask import Flask
from flask_login import login_required
app = Flask(__name__)

@app.route('/notes', methods=['GET', 'POST'])
def notes():
    return ''

@app.route('/notes/<int:id>', methods=['DELETE'])
@login_required
def delete_note(id):
    return ''
`
  });
  assert.deepEqual(ids(res, 'AUTH-002').map(f => `${f.file}:${f.line}`).sort(), ['main.py:4', 'web.py:5']);
});

test('AUTH-002: Next.js PATCH handlers are covered like POST, PUT and DELETE', async () => {
  const res = await scan({
    'app/api/items/[id]/route.ts': `export async function PATCH(req: Request) {
  return Response.json({});
}
`
  });
  assert.equal(ids(res, 'AUTH-002').length, 1);
});

test('AUTH-003: an owner word that is not an ownership check does not hide the lookup', async () => {
  const res = await scan({
    'routes.js': `const express = require('express');
const { requireAuth } = require('./auth');
const router = express.Router();
router.use(requireAuth);
router.get('/users/:userId', async (req, res) => {
  const user = await User.findById(req.params.userId);
  res.json(user);
});
router.get('/users/:userId/invoices/:id', async (req, res) => {
  const inv = await Invoice.findById(req.params.id);
  res.json(inv);
});
router.get('/docs/:id', async (req, res) => {
  const doc = await Doc.findById(req.params.id);
  logger.info('viewed', { userId: req.user.id });
  res.json(doc);
});
`,
    'main.py': `from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/invoices/{id}")
async def get_invoice(id: int, db=Depends(get_db), user=Depends(get_current_user)):
    return db.query(Invoice).filter(Invoice.id == id).first()
`
  });
  assert.deepEqual(ids(res, 'AUTH-003').map(f => `${f.file}:${f.line}`).sort(), ['main.py:6', 'routes.js:10', 'routes.js:14', 'routes.js:6']);
});

test('AUTH-003: writes by id are reported, owner-scoped and own-record writes are not', async () => {
  const res = await scan({
    'routes.js': `const express = require('express');
const { requireAuth } = require('./auth');
const router = express.Router();
router.use(requireAuth);
router.delete('/docs/:id', async (req, res) => {
  await prisma.doc.delete({ where: { id: req.params.id } });
  res.end();
});
router.patch('/docs/:id', async (req, res) => {
  await Doc.findByIdAndUpdate(req.params.id, { title: req.body.title });
  res.end();
});
router.delete('/posts/:id', async (req, res) => {
  await Post.deleteOne({ _id: req.params.id });
  res.end();
});
router.delete('/notes/:id', async (req, res) => {
  await prisma.note.delete({ where: { id: req.params.id, userId: req.user.id } });
  res.end();
});
router.patch('/me', async (req, res) => {
  await prisma.user.update({ where: { id: session.user.id }, data: { name: req.body.name } });
  res.end();
});
router.patch('/tasks/:id', async (req, res) => {
  const task = await Task.findById(req.params.id);
  if (task.ownerId !== req.user.id) return res.status(403).end();
  res.end();
});
`
  });
  assert.deepEqual(ids(res, 'AUTH-003').map(f => f.line).sort((a, b) => a - b), [6, 10, 14]);
});

test('coverage scorecard marks frameworks whose routing is not modelled as LIMITED', async () => {
  const res = await scan({
    'src/users.controller.ts': `import { Controller, Delete } from '@nestjs/common';
@Controller('users')
export class UsersController {
  @Delete(':id')
  remove() { return {}; }
}
`,
    'app/views.py': `from django.http import JsonResponse
def index(request):
    return JsonResponse({})
`,
    'plain/app.js': `const express = require('express');
const app = express();
app.get('/', (req, res) => res.end());
`
  });
  const limited = res.stats.coverageScorecard.filter(c => c.status === 'LIMITED').map(c => c.target);
  assert.deepEqual(limited, ['NestJS']);
  assert.ok(res.stats.coverageScorecard.some(c => /Django/.test(c.target) && c.status === 'ACTIVE'), 'Django routing is covered');
});

test('--online keeps one finding per package when an advisory covers several in one lockfile', async () => {
  const fetchImpl = async (url, init) => {
    if (url.endsWith('/v1/querybatch')) {
      const queries = JSON.parse(init.body).queries;
      return { ok: true, json: async () => ({ results: queries.map(() => ({ vulns: [{ id: 'GHSA-xxxx-yyyy-zzzz' }] })) }) };
    }
    return { ok: true, json: async () => ({ id: 'GHSA-xxxx-yyyy-zzzz', aliases: ['CVE-2099-0001'], summary: 'Shared bug', database_specific: { severity: 'HIGH' } }) };
  };
  const res = await scan({
    'package-lock.json': JSON.stringify({
      name: 'x', lockfileVersion: 3,
      packages: { '': { name: 'x' }, 'node_modules/aaa-pkg': { version: '1.0.0' }, 'node_modules/bbb-pkg': { version: '1.0.0' } }
    }, null, 2)
  }, { online: true, fetchImpl });
  assert.deepEqual(ids(res, 'CVE-2099-0001').map(f => f.package).sort(), ['aaa-pkg', 'bbb-pkg']);
});

test('AUTH-002: registration-style POST /users is a MEDIUM hint; recovery and token refresh are public by design', async () => {
  const res = await scan({
    'app.js': `const express = require('express');
const router = express.Router();
router.post('/users', async (req, res) => res.end());
router.post('/refresh-tokens', async (req, res) => res.end());
router.post('/verify-email', async (req, res) => res.end());
`,
    'main.py': `from fastapi import APIRouter
router = APIRouter()

@router.post("/password-recovery/{email}")
def recover(email: str):
    return {}
`
  });
  const found = ids(res, 'AUTH-002');
  assert.equal(found.length, 1);
  assert.equal(found[0].line, 3);
  assert.equal(found[0].severity, 'MEDIUM');
  assert.equal(found[0].confidence, 'LOW');
  assert.match(found[0].description, /registration/);
});

test('AUTH-002: a repeated Express route is one endpoint, guarded by auth on an earlier registration', async () => {
  const res = await scan({
    'app.js': `const express = require('express');
const { requireAuth } = require('./mw');
const app = express();
app.post('/cards', requireAuth);
app.post('/cards', (req, res) => res.end());
app.post('/feedback', checkCaptcha());
app.post('/feedback', saveFeedback());
`
  });
  assert.deepEqual(ids(res, 'AUTH-002').map(f => f.line), [6]);
  const cards = res.routes.filter(r => r.path === '/cards');
  assert.ok(cards.every(r => r.auth === 'protected'));
  assert.match(cards[1].evidence, /earlier registration/);
});

test('AUTH-001: an unauthenticated route under /private is treated like an admin route', async () => {
  const res = await scan({
    'main.py': `from fastapi import APIRouter
router = APIRouter(prefix="/private")

@router.post("/users/")
def create_user():
    return {}
`
  });
  assert.equal(ids(res, 'AUTH-001').length, 1);
  assert.equal(ids(res, 'AUTH-002').length, 0);
});

test('coverage scorecard marks Connexion (spec-driven routing) as LIMITED', async () => {
  const res = await scan({ 'config.py': `import connexion\napp = connexion.App(__name__)\n` });
  assert.ok(res.stats.coverageScorecard.some(c => c.target === 'Connexion' && c.status === 'LIMITED'));
});

test('middleware defined in another file is judged by its body, whatever its name', async () => {
  const res = await scan({
    'lib/security.js': `exports.appendUserId = () => {
  return (req, res, next) => {
    try {
      req.body.UserId = sessions.tokenMap[jwtFrom(req)].data.id;
      next();
    } catch (error) {
      res.status(401).json({ status: 'error' });
    }
  };
};
exports.isAccounting = () => (req, res, next) => {
  const decoded = verify(jwtFrom(req)) && decode(jwtFrom(req));
  if (decoded?.data?.role === 'accounting') { next(); } else { res.status(403).json({ error: 'no' }); }
};
exports.addRequestId = () => (req, res, next) => { req.id = makeId(); next(); };
exports.checkCaptcha = () => (req, res, next) => {
  if (req.body.captcha === expected(req.body.captchaId)) { next(); } else { res.status(401).send('Wrong answer'); }
};
`,
    'server.js': `const express = require('express');
const security = require('./lib/security');
const app = express();
app.post('/cards', security.appendUserId());
app.delete('/cards/:id', security.appendUserId(), removeCard());
app.put('/orders/:id/status', security.isAccounting(), toggleStatus());
app.post('/things', security.addRequestId(), createThing());
app.post('/comments', security.checkCaptcha(), createComment());
`
  });
  const byPath = Object.fromEntries(res.routes.map(r => [`${r.method} ${r.path}`, r.auth]));
  assert.deepEqual(byPath, {
    'POST /cards': 'protected',
    'DELETE /cards/:id': 'protected',
    'PUT /orders/:id/status': 'protected',
    'POST /things': 'unknown',
    'POST /comments': 'unknown'
  });
  assert.deepEqual(ids(res, 'AUTH-002').map(f => f.line), [7, 8]);
});

test('router.route() chains written across lines are discovered', async () => {
  const res = await scan({
    'user.route.js': `const express = require('express');
const auth = require('./auth');
const router = express.Router();

router
  .route('/:userId')
  .get(auth('getUsers'), getUser)
  .delete(removeUser);
`
  });
  assert.deepEqual(res.routes.map(r => `${r.method} ${r.auth}`), ['GET protected', 'DELETE unprotected']);
  assert.equal(ids(res, 'AUTH-002').length, 1);
});

test('validation, upload and rate-limit middleware do not make a route "unknown"', async () => {
  const res = await scan({
    'app.js': `const express = require('express');
const app = express();
app.post('/orders', validate(schema.order), createOrder);
app.post('/avatars', upload.single('file'), saveAvatar);
app.post('/notes', apiLimiter, createNote);
`
  });
  assert.ok(res.routes.every(r => r.auth === 'unprotected'));
  assert.ok(ids(res, 'AUTH-002').every(f => f.severity === 'HIGH'));
  assert.equal(ids(res, 'AUTH-002').length, 3);
});

test('AUTH-003 leaves seed and migration scripts alone', async () => {
  const body = `async function run() {\n  await Product.destroy({ where: { id: productId } });\n  const u = await User.findByPk(id);\n}\n`;
  const res = await scan({ 'data/datacreator.js': body, 'db/seeders/001-users.js': body, 'src/service.js': body });
  assert.deepEqual([...new Set(ids(res, 'AUTH-003').map(f => f.file))], ['src/service.js']);
});
