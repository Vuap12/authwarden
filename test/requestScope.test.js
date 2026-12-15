import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

// Cases from a reader review of the "three auth checks" write-up: a scope whose value the caller
// chooses, a whole request body spread into a write, and a lookup keyed by a parent id.

function tmpTree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-reqscope-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

async function findings(files, ruleId) {
  const dir = tmpTree(files);
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return res.findings.filter(f => f.ruleId === ruleId).map(f => `${f.file}:${f.line}:${f.severity}`);
}

const route = (lookup, path = '/invoices/:id') => ({
  'r.js': [
    `router.get('${path}', requireAuth, async (req, res) => {`,
    `  ${lookup}`,
    '  res.json(row);',
    '});',
    ''
  ].join('\n')
});

test('a scope value taken from the request is not an ownership check', async () => {
  const cases = [
    "const row = await Invoice.findOne({ where: { id: req.params.id, tenantId: req.headers['x-tenant'] } });",
    'const row = await Invoice.findOne({ where: { id: req.params.id, userId: req.query.userId } });',
    'const row = await Invoice.findOne({ where: { id: req.params.id, ownerId: req.body.ownerId } });',
    "const row = await Invoice.findOne({ where: { id: req.params.id, tenantId: req.get('x-tenant') } });",
    "const row = await Invoice.findOne({ where: { id: req.params.id, tenant_id: req.header('X-Tenant') } });"
  ];
  for (const lookup of cases) assert.deepEqual(await findings(route(lookup), 'AUTH-003'), ['r.js:2:HIGH'], lookup);

  const fastapi = await findings({
    'main.py': [
      '@app.get("/invoices/{id}")',
      'def read_invoice(id: int, request: Request, user=Depends(get_current_user)):',
      '    row = db.query(Invoice).filter(Invoice.id == id, Invoice.tenant_id == request.headers["x-tenant"]).first()',
      '    return row',
      ''
    ].join('\n')
  }, 'AUTH-003');
  assert.deepEqual(fastapi, ['main.py:3:HIGH']);
});

test('a scope value from the verified identity still counts', async () => {
  const cases = [
    'const row = await Invoice.findOne({ where: { id: req.params.id, tenantId: req.user.tenantId } });',
    'const row = await Invoice.findOne({ where: { id: req.params.id, userId: req.user.id } });',
    'const row = await Invoice.findOne({ where: { id: req.params.id, tenantId } });'
  ];
  for (const lookup of cases) assert.deepEqual(await findings(route(lookup), 'AUTH-003'), [], lookup);
});

test('a lookup keyed by a parent id from the request needs an ownership check', async () => {
  const cases = [
    ['const row = await OrderItem.findAll({ where: { orderId: req.params.id } });', '/orders/:id/items'],
    ['const row = await Order.findAll({ where: { userId: req.params.userId } });', '/users/:userId/orders'],
    ['const row = await Comment.find({ postId: req.params.postId });', '/posts/:postId/comments'],
    ['const row = await Order.findOne({ _id: req.params.id });', '/orders/:id']
  ];
  for (const [lookup, p] of cases) assert.deepEqual(await findings(route(lookup, p), 'AUTH-003'), ['r.js:2:HIGH'], lookup);
});

test('a parent id lookup after the parent was checked, or keyed by a loaded object, is fine', async () => {
  const checked = await findings({
    'r.js': [
      "router.get('/orders/:id/items', requireAuth, async (req, res) => {",
      '  const order = await Order.findOne({ where: { id: req.params.id, userId: req.user.id } });',
      '  if (!order) return res.sendStatus(404);',
      '  const items = await OrderItem.findAll({ where: { orderId: req.params.id } });',
      '  res.json(items);',
      '});',
      ''
    ].join('\n')
  }, 'AUTH-003');
  assert.deepEqual(checked, []);

  const loaded = await findings(route('const row = await OrderItem.findAll({ where: { orderId: order.id } });', '/orders/:id/items'), 'AUTH-003');
  assert.deepEqual(loaded, []);
});

const patch = (write) => ({
  'r.js': [
    "router.patch('/invoices/:id', requireAuth, async (req, res) => {",
    '  const invoice = await Invoice.findOne({ where: { id: req.params.id, userId: req.user.id } });',
    `  ${write}`,
    '  res.json(invoice);',
    '});',
    ''
  ].join('\n')
});

test('a whole request body spread or merged into a write is mass assignment', async () => {
  const cases = [
    'await invoice.update({ ...req.body });',
    'await invoice.update({ ...req.body, updatedAt: new Date() });',
    'await Invoice.update(req.body, { where: { id: invoice.id } });',
    'Object.assign(invoice, req.body);',
    'await prisma.invoice.update({ where: { id: invoice.id }, data: req.body });',
    'await prisma.invoice.update({ where: { id: invoice.id }, data: { ...req.body } });'
  ];
  for (const write of cases) assert.deepEqual(await findings(patch(write), 'AUTH-005'), ['r.js:3:MEDIUM'], write);
});

test('picked fields are not mass assignment', async () => {
  const cases = [
    'await invoice.update({ title: req.body.title, note: req.body.note });',
    'Object.assign(invoice, pick(req.body, ["title", "note"]));',
    'Object.assign(options, defaults);'
  ];
  for (const write of cases) assert.deepEqual(await findings(patch(write), 'AUTH-005'), [], write);
});

test('a body key the server fills in from the token is the caller\'s own id', async () => {
  const res = await findings({
    'lib/security.js': [
      'exports.appendUserId = () => (req, res, next) => {',
      '  req.body.UserId = tokenMap[jwtFrom(req)].data.id;',
      '  next();',
      '};',
      ''
    ].join('\n'),
    'routes/address.js': [
      "router.get('/addresses/:id', appendUserId(), async (req, res) => {",
      '  const row = await Address.findOne({ where: { id: req.params.id, UserId: req.body.UserId } });',
      '  res.json(row);',
      '});',
      ''
    ].join('\n')
  }, 'AUTH-003');
  assert.deepEqual(res, []);

  // Without that middleware the same lookup trusts whatever UserId the caller sends.
  const unset = await findings(route('const row = await Address.findOne({ where: { id: req.params.id, UserId: req.body.UserId } });', '/addresses/:id'), 'AUTH-003');
  assert.deepEqual(unset, ['r.js:2:HIGH']);
});

test('an id from the request body that is not a route parent is not a parent lookup', async () => {
  const captcha = await findings(route('const row = await Captcha.findOne({ where: { captchaId: req.body.captchaId } });', '/captcha/verify'), 'AUTH-003');
  assert.deepEqual(captcha, []);
});
