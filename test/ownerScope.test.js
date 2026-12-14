import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'fs';
import path from 'path';
import os from 'os';
import { runScan } from '../src/index.js';

// AUTH-003's ownership check must look inside the handler that runs the query, not at
// neighbouring code: a req.user in another route used to hide the finding.

function tmpTree(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aw-owner-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}

async function auth003(files) {
  const dir = tmpTree(files);
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return res.findings.filter(f => f.ruleId === 'AUTH-003').map(f => `${f.file}:${f.line}`);
}

const ORDERS = [
  "const express = require('express');",
  'const app = express();',
  "app.get('/orders/:id', async (req, res) => {",
  '  const order = await Order.findOne({ where: { id: req.params.id } });',
  '  res.json(order);',
  '});'
];

test('a req.user in a neighbouring Express route does not hide an unscoped lookup', async () => {
  const alone = await auth003({ 'app.js': ORDERS.join('\n') + '\n' });
  assert.deepEqual(alone, ['app.js:4']);

  const withMe = await auth003({
    'app.js': [...ORDERS, "app.get('/me', (req, res) => {", '  res.json(req.user);', '});', ''].join('\n')
  });
  assert.deepEqual(withMe, ['app.js:4']);

  const meAbove = await auth003({
    'app.js': [ORDERS[0], ORDERS[1], "app.get('/me', (req, res) => {", '  res.json(req.user);', '});', ...ORDERS.slice(2), ''].join('\n')
  });
  assert.deepEqual(meAbove, ['app.js:7']);
});

test('an owner check inside the same handler still counts, including outside a nested block', async () => {
  const scoped = await auth003({
    'app.js': [
      "const express = require('express');",
      'const app = express();',
      "app.get('/orders/:id', async (req, res) => {",
      '  const ownerId = req.user.id;',
      '  if (req.params.id) {',
      '    const order = await Order.findOne({ where: { id: req.params.id } });',
      '    if (order.ownerId !== ownerId) return res.sendStatus(404);',
      '    res.json(order);',
      '  }',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(scoped, []);
});

test('Python: a current_user in another view does not hide an unscoped Django lookup', async () => {
  const views = await auth003({
    'views.py': [
      'def report(request):',
      '    report_id = request.GET["report_id"]',
      '    return ServiceRequest.objects.get(id=report_id)',
      '',
      'def me(request):',
      '    return request.user_id',
      ''
    ].join('\n')
  });
  assert.deepEqual(views, ['views.py:3']);

  const scoped = await auth003({
    'views.py': [
      'def report(request):',
      '    report_id = request.GET["report_id"]',
      '    item = ServiceRequest.objects.get(id=report_id)',
      '    if item.user_id != request.user.id:',
      '        raise PermissionDenied()',
      '    return item',
      ''
    ].join('\n')
  });
  assert.deepEqual(scoped, []);
});

test('C#: an owner check in another action does not hide an unscoped FindAsync', async () => {
  const found = await auth003({
    'OrdersController.cs': [
      'public class OrdersController : ControllerBase',
      '{',
      '    [HttpGet("{id}")]',
      '    public async Task<IActionResult> Get(int id)',
      '    {',
      '        var order = await _db.Orders.FindAsync(id);',
      '        return Ok(order);',
      '    }',
      '',
      '    [HttpGet("mine")]',
      '    public IActionResult Mine()',
      '    {',
      '        var userId = User.FindFirst("sub").Value;',
      '        return Ok(_db.Orders.Where(o => o.UserId == userId));',
      '    }',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(found, ['OrdersController.cs:6']);
});

test('a long handler does not widen the window: a UserId far below the lookup does not hide it', async () => {
  const body = Array.from({ length: 30 }, (_, k) => `    const step${k} = compute(${k});`);
  const found = await auth003({
    'routes/order.ts': [
      'export function placeOrder () {',
      '  return (req: Request, res: Response) => {',
      '    const id = req.params.id',
      '    BasketModel.findOne({ where: { id } }).then((basket) => {',
      ...body,
      '      WalletModel.decrement({ balance: 1 }, { where: { UserId: req.body.UserId } })',
      '    })',
      '  }',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(found, ['routes/order.ts:4']);
});

// Load-then-check through a helper: the owner check sits at the call site, not in the helper.

async function auth003Severity(files) {
  const dir = tmpTree(files);
  const res = await runScan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return res.findings.filter(f => f.ruleId === 'AUTH-003').map(f => `${f.file}:${f.line}:${f.severity}`);
}

const HELPER = [
  "const express = require('express');",
  'const router = express.Router();',
  'async function loadOrder(id) {',
  '  return Order.findOne({ where: { id } });',
  '}'
];

test('a helper whose callers check ownership is a LOW hint, not a HIGH finding', async () => {
  const checked = await auth003Severity({
    'routes.js': [
      ...HELPER,
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await loadOrder(req.params.id);',
      '  if (!order || order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(checked, ['routes.js:4:LOW']);

  const unchecked = await auth003Severity({
    'routes.js': [
      ...HELPER,
      "router.get('/orders/:id', async (req, res) => {",
      '  res.json(await loadOrder(req.params.id));',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(unchecked, ['routes.js:4:HIGH']);
});

test('one unchecked caller, or no caller in the file, keeps the helper HIGH', async () => {
  const mixed = await auth003Severity({
    'routes.js': [
      ...HELPER,
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await loadOrder(req.params.id);',
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(order);',
      '});',
      "router.get('/public/orders/:id', async (req, res) => {",
      '  res.json(await loadOrder(req.params.id));',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(mixed, ['routes.js:4:HIGH']);

  const exportedOnly = await auth003Severity({
    'orders.js': [...HELPER, 'module.exports = { loadOrder };', ''].join('\n')
  });
  assert.deepEqual(exportedOnly, ['orders.js:4:HIGH']);
});

test('helper calls through this./self. and C#/Python helpers are followed', async () => {
  const cls = await auth003Severity({
    'svc.ts': [
      'export class OrderService {',
      '  private async loadOrder(id: string): Promise<Order> {',
      '    return this.repo.findOne({ where: { id } });',
      '  }',
      '  async get(id: string, user: User) {',
      '    const order = await this.loadOrder(id);',
      '    if (order.ownerId !== user.id) throw new ForbiddenException();',
      '    return order;',
      '  }',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(cls, ['svc.ts:3:LOW']);

  const cs = await auth003Severity({
    'OrdersController.cs': [
      '[Authorize]',
      '[Route("api/orders")]',
      'public class OrdersController : ControllerBase',
      '{',
      '    private async Task<Order> LoadOrder(int id)',
      '    {',
      '        return await _db.Orders.FindAsync(id);',
      '    }',
      '    [HttpGet("{id}")]',
      '    public async Task<IActionResult> Get(int id)',
      '    {',
      '        var order = await LoadOrder(id);',
      '        if (order.UserId != User.FindFirst("sub").Value) return Forbid();',
      '        return Ok(order);',
      '    }',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(cs, ['OrdersController.cs:7:LOW']);

  const py = await auth003Severity({
    'views.py': [
      'def _load_order(id):',
      '    return Order.objects.get(id=id)',
      '',
      '',
      'def order_detail(request, id):',
      '    order = _load_order(id)',
      '    if order.owner_id != request.user.id:',
      '        raise PermissionDenied',
      '    return JsonResponse(order.as_dict())',
      ''
    ].join('\n')
  });
  assert.deepEqual(py, ['views.py:2:LOW']);
});

test('a lookup in an inner callback reads ownership from the handler around it', async () => {
  const tx = await auth003Severity({
    'app.js': [
      "const app = require('express')();",
      "app.get('/orders/:id', auth, async (req, res) => {",
      '  const order = await sequelize.transaction(async (t) => {',
      '    return Order.findOne({ where: { id: req.params.id }, transaction: t });',
      '  });',
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(tx, []);

  const loop = await auth003Severity({
    'app.js': [
      "app.post('/orders/bulk', auth, async (req, res) => {",
      '  const uid = req.user.id;',
      '  req.body.ids.forEach(async (id) => {',
      '    const o = await Order.findOne({ where: { id } });',
      '    if (o.userId === uid) res.write(o);',
      '  });',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(loop, []);

  // Still reported when nothing in the handler checks ownership, even with a /me route next door.
  const unchecked = await auth003Severity({
    'app.js': [
      "const app = require('express')();",
      "app.get('/orders/:id', async (req, res) => {",
      '  const order = await sequelize.transaction(async (t) => {',
      '    return Order.findOne({ where: { id: req.params.id }, transaction: t });',
      '  });',
      '  res.json(order);',
      '});',
      "app.get('/me', (req, res) => res.json(req.user));",
      ''
    ].join('\n')
  });
  assert.deepEqual(unchecked, ['app.js:4:HIGH']);
});

test('route callbacks stop the walk, so routes registered together stay apart', async () => {
  const register = await auth003Severity({
    'app.js': [
      'module.exports = function register(app) {',
      "  app.get('/orders/:id', async (req, res) => {",
      '    res.json(await Order.findOne({ where: { id: req.params.id } }));',
      '  });',
      "  app.get('/me', (req, res) => {",
      '    res.json(req.user);',
      '  });',
      '};',
      ''
    ].join('\n')
  });
  assert.deepEqual(register, ['app.js:3:HIGH']);

  const elysia = await auth003Severity({
    'p.ts': [
      'export const orders = (app: Elysia) => {',
      "  app.get('/orders/:id', async ({ params }) => {",
      '    return db.order.findUnique({ where: { id: params.id } });',
      '  });',
      "  app.get('/me', ({ store }) => store.userId);",
      '  return app;',
      '};',
      ''
    ].join('\n')
  });
  assert.deepEqual(elysia, ['p.ts:3:HIGH']);
});

test('helper callers: Java throws clauses are read, names in comments and strings are not calls', async () => {
  const java = await auth003Severity({
    'OrderController.java': [
      '@RestController',
      'public class OrderController {',
      '  private Order loadOrder(Long id) throws NotFoundException {',
      '    return orderRepository.findById(id).orElseThrow();',
      '  }',
      '  @GetMapping("/orders/{id}")',
      '  public Order get(@PathVariable Long id, Principal principal) {',
      '    Order order = loadOrder(id);',
      '    if (!order.getOwnerId().equals(currentUserId(principal))) throw new AccessDeniedException("no");',
      '    return order;',
      '  }',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(java, ['OrderController.java:4:LOW']);

  const mentions = await auth003Severity({
    'r.js': [
      'async function loadOrder(id) {',
      '  return Order.findOne({ where: { id } });',
      '}',
      '// loadOrder(id) is used by req.user flows',
      "const doc = 'loadOrder(req.user.id)';",
      'module.exports = { loadOrder };',
      ''
    ].join('\n')
  });
  assert.deepEqual(mentions, ['r.js:2:HIGH']);
});

// Cases found in review: each must stay HIGH, as in 1.14.2.

test('the outward walk only leaves known wrappers, so handlers without a req parameter stay apart', async () => {
  const socket = await auth003Severity({
    'io.js': [
      "io.on('connection', (socket) => {",
      "  socket.on('mine', async () => {",
      '    socket.emit(await Order.findAll({ where: { userId: socket.data.userId } }));',
      '  });',
      "  socket.on('order', async (id) => {",
      '    socket.emit(await Order.findByPk(id));',
      '  });',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(socket, ['io.js:6:HIGH']);

  const typed = await auth003Severity({
    'routes.ts': [
      'export function registerRoutes(app: Express) {',
      "  app.get('/me', (req: Request, res: Response): void => {",
      '    res.json(req.user);',
      '  });',
      "  app.get('/orders/:id', (req: Request, res: Response): void => {",
      '    Order.findById(req.params.id).then((o) => res.json(o));',
      '  });',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(typed, ['routes.ts:6:HIGH']);
});

test('only a real helper with checked calls is lowered', async () => {
  // A one-line const above an inline route is not the route's name.
  const wrapped = await auth003Severity({
    'r.js': [
      "const router = require('express').Router();",
      'const getUserId = (req) => req.user.id;',
      "router.get('/orders/:id', asyncHandler(async (req, res) => {",
      '  res.json(await Order.findById(req.params.id));',
      '}));',
      "router.get('/mine', asyncHandler(async (req, res) => {",
      '  res.json(await Order.findAll({ where: { userId: getUserId(req) } }));',
      '}));',
      ''
    ].join('\n')
  });
  assert.deepEqual(wrapped, ['r.js:4:HIGH']);

  // An endpoint is reachable directly, whatever its callers check.
  const flask = await auth003Severity({
    'app.py': [
      "@app.route('/orders/<int:id>')",
      'def get_order(id):',
      '    return Order.query.filter_by(id=id).first()',
      '',
      "@app.route('/my/orders/<int:id>')",
      '@login_required',
      'def my_order(id):',
      '    order = get_order(id)',
      '    if order.user_id != current_user.id:',
      '        abort(404)',
      '    return order',
      ''
    ].join('\n')
  });
  assert.deepEqual(flask, ['app.py:3:HIGH']);

  // Two classes with a get method: the other one's check says nothing about this one.
  const sameName = await auth003Severity({
    'views.py': [
      'class OrderView(View):',
      '    def get(self, request, pk):',
      '        return JsonResponse(Order.objects.get(pk=pk).as_dict())',
      '',
      'class MyOrderView(View):',
      '    def get(self, request, pk):',
      '        return JsonResponse(Order.objects.filter(pk=pk, owner_id=request.user.id).first())',
      ''
    ].join('\n')
  });
  assert.deepEqual(sameName, ['views.py:3:HIGH']);

  // Passed by reference: router.get(path, getOrder) runs it with no check.
  const byRef = await auth003Severity({
    'r.js': [
      'async function getOrder(req, res) {',
      '  res.json(await Order.findById(req.params.id));',
      '}',
      "router.get('/orders/:id', getOrder);",
      "router.get('/admin/orders/:id', async (req, res) => {",
      '  if (!req.user.isAdmin) return res.sendStatus(403);',
      '  return getOrder(req, res);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(byRef, ['r.js:2:HIGH']);
});

test('round two: endpoints, public methods and overloads are never lowered', async () => {
  // router.route().all(handler) is a route callback, not Promise.all: the walk stops there.
  const routeAll = await auth003Severity({ 'r.js': [
      "module.exports = function register(router) {",
      "  router.route('/orders/:id')",
      "    .all(async (req, res, next) => {",
      "      req.order = await Order.findById(req.params.id);",
      "      next();",
      "    })",
      "    .get((req, res) => res.json(req.order));",
      "  router.get('/me', (req, res) => {",
      "    res.json(req.user);",
      "  });",
      "};",
      ''
    ].join('\n') });
  assert.deepEqual(routeAll, ['r.js:4:HIGH']);

  // A public service method can be called from another file without the check.
  const service = await auth003Severity({ 'orders.service.ts': [
      "@Injectable()",
      "export class OrdersService {",
      "  constructor(private repo: Repository<Order>) {}",
      "",
      "  async findOne(id: string) {",
      "    return this.repo.findOne({ where: { id } });",
      "  }",
      "",
      "  async findMine(id: string, userId: string) {",
      "    const order = await this.findOne(id);",
      "    if (order.ownerId !== userId) throw new ForbiddenException();",
      "    return order;",
      "  }",
      "}",
      ''
    ].join('\n') });
  assert.deepEqual(service, ['orders.service.ts:6:HIGH']);

  // A decorator above a comment line still marks an endpoint.
  const commented = await auth003Severity({ 'app.py': [
      "from flask import Flask, abort",
      "from flask_login import current_user",
      "app = Flask(__name__)",
      "",
      "@app.route('/orders/<int:id>')",
      "# public: anyone can look up an order",
      "def get_order(id):",
      "    return Order.query.filter_by(id=id).first_or_404()",
      "",
      "@app.route('/me/orders/<int:id>')",
      "def my_order(id):",
      "    order = get_order(id)",
      "    if order.user_id != current_user.id:",
      "        abort(404)",
      "    return order",
      ''
    ].join('\n') });
  assert.deepEqual(commented, ['app.py:8:HIGH']);

  // A Flask-RESTful Resource method is an endpoint with no decorator.
  const resource = await auth003Severity({ 'res.py': [
      "from flask_restful import Resource",
      "",
      "class OrderResource(Resource):",
      "    def get(self, id):",
      "        return Order.query.filter_by(id=id).first().to_dict()",
      "",
      "    def put(self, id):",
      "        order = self.get(id)",
      "        if order['user_id'] != current_user.id:",
      "            abort(403)",
      "        return order",
      ''
    ].join('\n') });
  assert.deepEqual(resource, ['res.py:5:HIGH']);
});

test('a private overload is a second declaration, not a checked call', async () => {
  const java = await auth003Severity({
    'Loader.java': [
      'public class Loader {',
      '    private Order load(Long id) {',
      '        return repo.findById(id).orElseThrow();',
      '    }',
      '    private <T extends Order> T load(Long id, Class<T> type, String ownerId) {',
      '        return type.cast(load(id));',
      '    }',
      '    public Order mine(Long id, String ownerId) {',
      '        return load(id, Order.class, ownerId);',
      '    }',
      '}',
      ''
    ].join('\n')
  });
  assert.deepEqual(java, ['Loader.java:3:HIGH']);
});

test('round three: request-taking functions and brace-less callers are never lowered', async () => {
  // A brace-less arrow caller has no function to cut the window to, so /me's req.user is not evidence.
  const braceless = await auth003Severity({
    'r.js': [
      'async function getOrder(req, res) {',
      '  const order = await Order.findById(req.params.id);',
      '  res.json(order);',
      '}',
      "router.get('/me', (req, res) => res.json(req.user));",
      "router.get('/orders/:id', (req, res) => getOrder(req, res));",
      ''
    ].join('\n')
  });
  assert.deepEqual(braceless, ['r.js:2:HIGH']);

  const plainHelper = await auth003Severity({
    'r.js': [
      'async function loadOrder(id) {',
      '  return Order.findById(id);',
      '}',
      "router.get('/me', (req, res) => res.json(req.user));",
      "router.get('/orders/:id', async (req, res) => res.json(await loadOrder(req.params.id)));",
      ''
    ].join('\n')
  });
  assert.deepEqual(plainHelper, ['r.js:2:HIGH']);

  // A Django function view takes the request: urls.py routes to it, whatever its callers check.
  const fbv = await auth003Severity({
    'views.py': [
      'from django.http import JsonResponse, Http404',
      '',
      'def order_detail(request, pk):',
      '    order = Order.objects.get(pk=pk)',
      '    return JsonResponse(order.to_dict())',
      '',
      'def my_order(request, pk):',
      '    resp = order_detail(request, pk)',
      '    if request.user.id != resp.owner_id:',
      '        raise Http404()',
      '    return resp',
      ''
    ].join('\n')
  });
  assert.deepEqual(fbv, ['views.py:4:HIGH']);
});

// An owner check after the lookup only counts if the handler has not already sent the object back.
// Reported by Sunnatulla E. on Medium: an early `return res.json({ pdf: order.pdfUrl })` above the check.

test('an early response that carries the object comes before the owner check', async () => {
  const inline = await auth003Severity({
    'r.js': [
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await Order.findOne({ where: { id: req.params.id } });',
      "  if (req.query.format === 'pdf') return res.json({ pdf: order.pdfUrl });",
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(inline, ['r.js:2:HIGH']);

  const helper = await auth003Severity({
    'r.js': [
      'async function loadOrder(id) {',
      '  return Order.findOne({ where: { id } });',
      '}',
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await loadOrder(req.params.id);',
      "  if (req.query.format === 'pdf') return res.json({ pdf: order.pdfUrl });",
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(helper, ['r.js:2:HIGH']);

  // Spread over several lines, the response still names the object.
  const multiline = await auth003Severity({
    'r.js': [
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await Order.findByPk(req.params.id);',
      '  if (req.query.preview) {',
      '    return res.json({',
      '      total: order.total,',
      '    });',
      '  }',
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(multiline, ['r.js:2:HIGH']);

  const fastapi = await auth003Severity({
    'main.py': [
      '@app.get("/orders/{id}")',
      'def read_order(id: int, fmt: str = "", user=Depends(get_current_user)):',
      '    order = db.query(Order).filter(Order.id == id).first()',
      '    if fmt == "summary":',
      '        return {"total": order.total}',
      '    if order.owner_id != user.id:',
      '        raise HTTPException(404)',
      '    return order',
      ''
    ].join('\n')
  });
  assert.deepEqual(fastapi, ['main.py:3:HIGH']);
});

test('responses that do not carry the object, and checks before the response, still count', async () => {
  const notFound = await auth003Severity({
    'r.js': [
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await Order.findByPk(req.params.id);',
      "  if (!order) return res.status(404).json({ error: 'not found' });",
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      "  if (req.query.format === 'pdf') return res.json({ pdf: order.pdfUrl });",
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(notFound, []);

  const helperChecked = await auth003Severity({
    'r.js': [
      'async function loadOrder(id) {',
      '  return Order.findOne({ where: { id } });',
      '}',
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await loadOrder(req.params.id);',
      '  if (!order) return res.sendStatus(404);',
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      "  if (req.query.format === 'pdf') return res.json({ pdf: order.pdfUrl });",
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(helperChecked, ['r.js:2:LOW']);
});

test('an early response gated on the object itself is public by design', async () => {
  const pub = await auth003Severity({
    'r.js': [
      "router.get('/posts/:id', requireAuth, async (req, res) => {",
      '  const post = await Post.findByPk(req.params.id);',
      '  if (post.isPublic) return res.json(post);',
      "  if (post.visibility === 'shared') {",
      '    return res.json(post);',
      '  }',
      '  if (post.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(post);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(pub, []);
});

// Reported by Sunnatulla E. on Medium: a field copied out first (const pdf = order.pdfUrl) and
// sent back early still leaks the order.
test('an early response that carries a value copied out of the object comes before the owner check', async () => {
  const lines = (copy, send) => ({
    'r.js': [
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await Order.findOne({ where: { id: req.params.id } });',
      `  ${copy}`,
      `  if (req.query.format === 'pdf') return res.json(${send});`,
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(await auth003Severity(lines('const pdf = order.pdfUrl;', '{ pdf }')), ['r.js:2:HIGH']);
  assert.deepEqual(await auth003Severity(lines('const { pdfUrl, total } = order;', '{ pdfUrl }')), ['r.js:2:HIGH']);
  assert.deepEqual(await auth003Severity(lines('const dto = toDto(order);', 'dto')), ['r.js:2:HIGH']);
  // A copy of a copy.
  assert.deepEqual(await auth003Severity(lines('const pdf = order.pdfUrl; const link = signUrl(pdf);', '{ link }')), ['r.js:2:HIGH']);
  // A spread copy: the three dots in front of the name are not a member access.
  assert.deepEqual(await auth003Severity(lines('const data = { ...order };', 'data')), ['r.js:2:HIGH']);
  assert.deepEqual(await auth003Severity(lines('const data = { ...order.dataValues };', 'data')), ['r.js:2:HIGH']);
  assert.deepEqual(await auth003Severity(lines('const data = [...order.items];', '{ data }')), ['r.js:2:HIGH']);
  assert.deepEqual(await auth003Severity(lines('const format = req.query.format;', '{ ...order, format }')), ['r.js:2:HIGH']);

  const fastapi = await auth003Severity({
    'main.py': [
      '@app.get("/orders/{id}")',
      'def read_order(id: int, fmt: str = "", user=Depends(get_current_user)):',
      '    order = db.query(Order).filter(Order.id == id).first()',
      '    pdf = order.pdf_url',
      '    if fmt == "pdf":',
      '        return {"pdf": pdf}',
      '    if order.owner_id != user.id:',
      '        raise HTTPException(404)',
      '    return order',
      ''
    ].join('\n')
  });
  assert.deepEqual(fastapi, ['main.py:3:HIGH']);
});

test('values copied out of the object do not leak when the response does not carry them', async () => {
  const unrelated = await auth003Severity({
    'r.js': [
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await Order.findOne({ where: { id: req.params.id } });',
      '  const pdf = order.pdfUrl;',
      "  const format = req.query.format || 'json';",
      "  if (format === 'none') return res.json({ format });",
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json({ pdf });',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(unrelated, []);

  // A field of the same name on another object is not the object.
  const member = await auth003Severity({
    'r.js': [
      "router.get('/orders/:id', requireAuth, async (req, res) => {",
      '  const order = await Order.findOne({ where: { id: req.params.id } });',
      '  const data = { ...cart.order };',
      "  if (req.query.format === 'cart') return res.json(data);",
      '  if (order.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(order);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(member, []);

  // Gated on a value copied from the object: public by design, like post.isPublic.
  const gated = await auth003Severity({
    'r.js': [
      "router.get('/posts/:id', requireAuth, async (req, res) => {",
      '  const post = await Post.findByPk(req.params.id);',
      '  const { isPublic } = post;',
      '  if (isPublic) return res.json(post);',
      '  if (post.userId !== req.user.id) return res.sendStatus(404);',
      '  res.json(post);',
      '});',
      ''
    ].join('\n')
  });
  assert.deepEqual(gated, []);
});

test('a lookup written inside a string is not code', async () => {
  const demo = await auth003Severity({
    'catalog.js': [
      'export const findings = [{',
      '  codeSnippet: [',
      "    { lineNumber: 42, content: '  const order = await Order.findById(req.params.id);', isTarget: true },",
      "    { lineNumber: 43, content: '  return res.json(order);', isTarget: false }",
      '  ]',
      '}];',
      ''
    ].join('\n')
  });
  assert.deepEqual(demo, []);
});
