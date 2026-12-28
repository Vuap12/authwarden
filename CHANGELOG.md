# Changelog

## 1.19.1

### Fixed
- Flask: a `url_prefix` given at `register_blueprint()` is applied when the blueprint is declared in the same file or imported under an alias (`from .auth import auth as auth_blueprint`), and it replaces the prefix given to `Blueprint()`, as Flask does. Routes were listed as `/login` instead of `/auth/login`. (Contributed by blazze-dev in #49, closes #1.)
- Django: a missed finding. A class-based view whose `dispatch()` writes before it calls `super().dispatch()` was labelled `protected`, although the auth mixins and the DRF permission checks run only after that write. The route is now `unknown` and its finding has LOW confidence. A write that only a signed-in user reaches still counts as protected: inside `if request.user.is_authenticated:`, or after a branch that returns or raises for anonymous callers. (Contributed by ysfce in #46, closes #44.)
- Django: a missed finding. AUTH-003 now reads `get_object_or_404(Order, pk=pk)`. A view that loads an object this way and never checks who owns it was not reported. An owner field in the lookup (`user=request.user`), `check_object_permissions()` after the lookup, or an owner comparison that raises or returns counts as a check. A branch that only logs does not, and neither does `if settings.STRICT and order.owner != request.user:`. These findings have LOW confidence. (Contributed by Vuap12 in #47, closes #45.)
- Django: fewer false alarms from AUTH-003 after `Model.objects.get()`. `if order.owner != request.user:` followed by `raise PermissionDenied` or a `return` on the next line is recognised, also with `order.shop.owner`, `owner_id`, brackets, or `and not request.user.is_staff`. Still reported although it is safe: `if order.owner == request.user: return ...` with the `raise` at the end of the view. (Contributed by Vuap12 in #47.)
- Django: fewer false alarms for a view that checks `request.user` in its body. The check still counts after an exit that can only answer 404 or 405, with `redirect_to_login()`, with `not request.user.is_authenticated or not request.user.is_active`, and after a call on a plain local collection (`seen = set()`, then `seen.add(1)`). (Contributed by Shahbaz Ahmed in #50.)
- Django: a missed finding. A many-to-many `.set()` before the check (`post.tags.set([1])`) is a write, so the view is not `protected`. (Contributed by Shahbaz Ahmed in #50.)

## 1.19.0

### Added
- Django and Django REST Framework routes are read: `urlpatterns` with `path()`, `re_path()` and `include()` prefixes, function and class-based views. Recognised guards are `@login_required`, `@permission_required`, `LoginRequiredMixin`, `PermissionRequiredMixin`, `LoginRequiredMiddleware`, DRF `permission_classes` with `DEFAULT_PERMISSION_CLASSES`, and a check of `request.user` at the start of the view. A decorator, mixin or permission class that AuthWarden does not know makes the route `unknown`, not `unprotected`. DRF routers (`include(router.urls)`) are reported as `unknown`. (Contributed by Shahbaz Ahmed in #38, closes #4.)

### Fixed
- AUTH-003 no longer counts an owner word in a TypeScript type as an ownership check. `const { userId } = jwt.decode(token) as { userId: string }` was clean, while the same line without the cast was HIGH. The same goes for `satisfies`, `const data: { userId: string } = ...`, `parse<{ userId: string }>(...)`, and `JSON.parse(...).userId`. A type on a value that comes from the session changes nothing. (Reported by Sunnatulla E. in a comment on the Medium write-up.)

## 1.18.1

### Fixed
- A missed finding: a check that runs only sometimes was labelled `protected`. `if (process.env.VERCEL === '1') await verifySignature(req)` or `if (settings.private) await requireUser()`, followed by the work, is now `unknown` with LOW confidence. Conditions about the caller, the HTTP method or `NODE_ENV` are not affected, nor is a branch that makes the check and the only write itself.
- A missed finding: ``header !== `Bearer ${process.env.CRON_SECRET}` `` without a test that the secret is set was labelled `protected`. While the variable is missing, the expected value is the text `Bearer undefined`, which anyone can send. The route is now `unknown`, also when a helper makes the comparison. `if (!secret || header !== ...)` still protects, and so does a validated `env` object instead of `process.env`.

## 1.18.0

### Changed
- The terminal report shows more than three `AUTH-003` findings with LOW confidence as one line with their number, so they no longer bury the other findings. `--show-all` lists them. Nothing else changes: they count in the summary and for `--fail-on`, and JSON, SARIF, Markdown and HTML reports contain every finding.

### Fixed
- A missed finding: a second condition next to an auth call in the same `if` was labelled `protected`. `if (!(await auth()) && settings.private) return 401` lets anonymous callers through when the setting is off; the route is now `unknown`, as 1.17.7 already does for `!session && settings.private`.

## 1.17.7

### Added
- Auth helpers imported through the `imports` field of `package.json` are followed: `import { whoami } from '#lib/user'` with `"imports": { "#lib/*": "./lib/*.ts" }`. As in Node.js, the nearest `package.json` decides, an exact key wins, then the most specific pattern. Entries with conditions, fallback lists or a target outside `./` are not followed, because which file runs depends on the environment. (Contributed by bgongre in #35, closes #34.)
- Auth helpers called through a namespace import are followed: `import * as user from '../lib/user'`, then `await user.whoami()`. (Contributed by Shahbaz Ahmed in #36, closes #31.)
- A function that a handler is passed to is judged by its body, whatever its name: `export const POST = withTeam(async (req) => { ... })`, `memberAction(async (member, formData) => { ... })`, `withApi({ handler: async () => { ... } })`. When it turns away a caller without a session before it runs the handler, the route is `protected` and the evidence names it: `auth check in withTeam() (lib/wrap.ts)`. When it checks the caller but some requests may reach the handler unchecked, the route is `unknown` and its finding has LOW confidence: a public path before the check, a check behind an option, or `{ auth: 'none' }` on the route. A wrapper that never rejects changes nothing. This covers Next.js Route Handlers, Pages Router default exports and Server Actions. Wrappers written with another wrapper are followed too: `withAdmin = (handler) => withUser(async (req) => handler(req))`. Wrappers from a package are not followed. (Closes #33.)
- Pages Router: a wrapped or local handler that the default export hands the request to is followed, per method: `if (req.method === 'GET') return getHandler(req, res)` with `const getHandler = withTeam(...)`.
- `next-safe-action` clients are followed to their `.use()` middleware, including the client they extend: `memberClient.schema(...).action(...)`.
- A value of the request compared with a secret of the environment is an auth check: `if (!token || token !== process.env.INTERNAL_API_KEY) return res.status(401)...`, also as `Bearer ${secret}` and in a helper: `if (!hasCronSecret(req)) return ...`. A comparison that is skipped while the secret is not set does not count, and `token !== process.env.KEY` alone makes the route `unknown`: with no header and no secret configured, both sides are `undefined` and the request gets through.
- Helpers that return the refusal are followed to the caller's `if (result.error) return ...`, `if ('error' in result) return ...` or `if (isAuthError(result)) return ...`, and helpers that look up a session from a cookie count as reading the caller. A helper that refuses only some requests, such as `parseRequest(req, schema)` with a `skipAuth` option, makes the route `unknown`.

### Fixed
- A missed finding, present since 1.17.4: an auth helper called only inside an inner function that may never run no longer protects the route. `const f = async () => { await requireUser(); }` without a call to `f`, or `items.forEach(async () => { await requireUser(); })`, was labelled `protected`. The same goes for `map()` and other list callbacks, `.catch()`, timers and `after()`. A callback that a wrapper runs still counts: `db.$transaction(async (tx) => { await requireUser(); ... })`. So does a list callback that makes the check and the write itself: `ids.map(async (id) => { await requireUser(); await db.post.delete(...); })`.
- A local value with the same name as an imported helper is no longer taken for that helper: `const { requireUser } = tools`, or a local `user` object next to `import * as user`. A function parameter with that name is not told apart yet.
- A missed finding: a rate limit for anonymous callers no longer counts as an auth check. `if (!session) { const { success } = await limit(ip); if (!success) throw ...; }` lets every caller below the limit through, but was labelled `protected`. A nested check of another credential (`if (!apiKey) return 401`) still counts.
- Missed findings: checks written in the handler that some anonymous callers get past were labelled `protected`. With a second condition, `if (!session && settings.private) return 401`, or a database write in a `catch` or `finally` block that runs when the check fails, the route is now `unknown` and its finding has LOW confidence. Without `await`, `requireUser();` on an async helper no longer counts. `if (!session && !apiKey)` still protects.
- Starting a sign-in, `oauthController.authorize(params)`, is no longer taken for an auth check.
- A record looked up from the request body, `getUser(await req.json())`, is no longer taken for the caller.

## 1.17.6

### Fixed
- An auth check that runs only after a database write no longer protects the route. `await db.post.create(...)` followed by `await requireUser()` was labelled `protected`, although the row is written before anyone is turned away. It is now reported (AUTH-004, AUTH-002, or AUTH-001 on admin routes), and the evidence names the line: `auth check runs after the database write on line 5`. This covers Server Actions, Next.js Route Handlers, Pages Router handlers and inline Express handlers, for writes through `db` / `prisma` / `drizzle` and Supabase `.from(...)`. Writes inside a branch or an inner function, and bookkeeping rows such as audit logs and rate limits, are not counted.

### Changed
- `authwarden routes` counts Proxy-only routes apart from protected ones: `2 protected, 3 Proxy only` instead of `5 protected (3 by Proxy only)`. They are the routes to review first, and the old total made them look covered. The JSON output is unchanged: `summary.protected` still includes them, with `summary.proxyOnly` next to it. (Suggested by SHAHBAZ AHMED in a comment on the Medium write-up.)

## 1.17.5

### Fixed
- 1.17.4 regression, a missed finding: a same-file helper that returns `null` without a session (`if (!session) return null`) was counted as an auth check even when the Server Action ignored the result. Such an action is reported as AUTH-004 again. A helper now protects its caller only if it throws or redirects without a session on every path, or if the caller rejects the missing value (`if (!user) throw ...`) or returns the helper's 401 / 403 response. A check behind an option (`skipAuth`), after an early `return null`, inside a `try` that drops the error, or in a call that is not awaited does not count.
- An auth check made in a helper from another file counts. `const owner = await currentUserId()` with `currentUserId()` imported from `lib/user.ts` was reported as a mutation without auth (AUTH-004, AUTH-002, or AUTH-001 on admin routes). Helpers are followed through relative ES imports, the `@/` and `~/` aliases, barrel files and `cache()`, up to three calls away. This applies to Server Actions, Next.js Route Handlers, Pages Router handlers and inline Express handlers, and the route inventory names the helper and its file: `auth check in currentUserId() (lib/user.ts)`. Helpers loaded with `require()` or imported from a package, including another workspace package, are not followed; list their names in `authIdentifiers`. (Raised by Pascal in a comment on the Medium write-up.)

## 1.17.4

### Fixed
- A Server Action that gets the caller from a function in the same file (`const owner = await currentUserId()`, where `currentUserId()` calls `verifySession()`) is no longer reported as AUTH-004, a mutation without an auth check. The route inventory shows it as protected, with the helper named as evidence (`auth check in currentUserId()`). A helper that checks nothing still does not count.

### Tests
- An owner id renamed through a same-file helper (`const owner = ownerFrom(formData)`, then `authorId: owner`) is covered by a test. It was already reported. (Question from Pascal in a comment on the Medium write-up.)

## 1.17.3

### Fixed
- AUTH-003 no longer treats a decoded token as the caller's identity. 1.17.2 counted `jwt.decode(...)` like `jwt.verify(...)`, so `const { userId } = jwt.decode(formData.get('token'))` scanned clean, though decoding checks no signature and the caller can write any claim. Only verifying calls (`verify`, `jwtVerify`, `getToken`, `unsealData`) count now; `security.verify(t) && security.decode(t)` still does.
- AUTH-003 follows an owner key whose value is a call on caller input: `Schema.safeParse({ userId: formData.get('userId') })` followed by `parsed.data.userId` scanned clean, while the `Object.fromEntries(formData)` form was reported.

(Both reported by Sunnatulla E. in a comment on the Medium write-up.)

## 1.17.2

### Fixed
- AUTH-003 follows a caller-chosen value through intermediate names. `const data = Schema.parse(Object.fromEntries(formData))` followed by `authorId: data.userId`, and `const parsed = Schema.safeParse(...)` followed by `const { userId } = parsed.data` (the form pattern in the Next.js docs), were counted as an ownership scope. A value checked against the session first still counts. (Reported by Sunnatulla E. in a comment on the Medium write-up.)
- An owner id unpacked from a verified or decoded token (`jwt.verify(...)`, `security.decode(tmpToken)`) is treated as the caller's identity, not as request input.

## 1.17.1

### Fixed
- AUTH-003 treats owner values read from a Server Action's input as chosen by the caller, not only owner-named arguments: `formData.get('userId')`, `const { userId } = Object.fromEntries(formData)` in a `useActionState` action, and `input.userId` off a single object argument. (Reported by Sunnatulla E. in a comment on the Medium write-up.)
- AUTH-003 treats an owner variable assigned from request input as chosen by the caller in any handler: `const userId = req.query.userId`, `const ownerId = req.headers['x-user-id']`, `const { userId } = req.body`, and in a Next.js Route Handler a user id forwarded by Proxy in a header (`(await headers()).get('x-user-id')`). Such a value was counted as an ownership scope. A body key that the project fills in from the token before the handler runs still counts. (Raised by arun rajkumar in a comment on the dev.to write-up.)
- AUTH-003 reads `deleteMany` and `updateMany` keyed by id as lookups. `deleteMany({ where: { id: postId } })` with no owner scope was not reported at all. (Reported by Sunnatulla E.)

## 1.17.0

### Added
- Route inventory marks Next.js routes whose only check is in `proxy.ts` / `middleware.ts` as `PROXY ONLY` (`"proxyOnly": true` in JSON, with a `proxyOnly` count in the summary). Next.js no longer treats Proxy bypasses as vulnerabilities and does not consider Proxy an authorization boundary, so these routes need a check in the handler. They are still counted as `protected`, and no new finding is raised.

### Fixed
- AUTH-003 no longer counts an ownership check against a Server Action argument. `deletePost(postId, userId)` that loads the post and throws when `post.authorId !== userId` was reported as protected, though the caller sends `userId`; the same goes for `where: { id, authorId: userId }`. The finding now names the argument. A check that compares the argument with the session (`if (userId !== session.userId)`) still counts. (Reported by Sunnatulla E. in a comment on the Medium write-up.)

## 1.16.0

### Fixed
- AUTH-003 no longer counts a scope whose value the caller chooses as an ownership check. `where: { id, tenantId: req.headers['x-tenant'] }`, `userId: req.query.userId`, `ownerId: req.body.ownerId` and `Invoice.tenant_id == request.headers["x-tenant"]` (FastAPI / SQLAlchemy) were reported as protected; the finding now says the scope value comes from the request. A body key that the project fills in from the token before the handler runs (`req.body.UserId = tokenMap[jwtFrom(req)].data.id`) still counts as the caller's own id.
- AUTH-003 reports lookups keyed by a parent id from the route: `OrderItem.findAll({ where: { orderId: req.params.id } })` on `/orders/:id/items`, `where: { userId: req.params.userId }`, `Comment.find({ postId: req.params.postId })` and Mongo `findOne({ _id: req.params.id })`. A parent checked earlier in the same handler still covers the lookup.
- AUTH-005 (mass assignment) catches the whole request body spread or merged into a write: `update({ ...req.body })`, `Model.update(req.body, { where })`, `Object.assign(row, req.body)`, `row.set(req.body)` and Prisma's `data: req.body`. Picked fields are not reported.

(Reported by OBSIDIAN Studio in a comment on the dev.to write-up.)

## 1.15.3

### Fixed
- AUTH-003 follows a spread copy of the looked-up object to an early response. `const data = { ...order }` (or `{ ...order.dataValues }`) followed by `return res.json(data)` above the ownership check was not reported, because a name right after a dot was read as a field of another object. A name after a spread's three dots now counts as the object, also inside the response itself (`res.json({ ...order, format })`); a field of the same name on another object (`{ ...cart.order }`) still does not. (Reported by Sunnatulla E. in a comment on the Medium write-up.)

## 1.15.2

### Fixed
- AUTH-003 follows values copied out of the looked-up object to an early response. `const pdf = order.pdfUrl` followed by `if (req.query.format === 'pdf') return res.json({ pdf })` above the ownership check was not reported, because the response did not name `order`. A field copy, a destructure (`const { pdfUrl } = order`), a call (`const dto = toDto(order)`) and copies of those now carry the object; a response gated on such a value (`const { isPublic } = post; if (isPublic) ...`) is still public by design. (Reported by Sunnatulla E. in a comment on the Medium write-up.)

## 1.15.1

### Fixed
- AUTH-003 no longer counts an ownership check that comes after the handler can already send the object back. `if (req.query.format === 'pdf') return res.json({ pdf: order.pdfUrl })` above `if (order.userId !== req.user.id)` leaks the order to any caller; the inline lookup was not reported and the helper form was lowered to LOW. The finding now names the line that responds before the check. Responses that do not carry the object (`if (!order) return res.sendStatus(404)`) and responses gated on the object's own state (`if (post.isPublic) return res.json(post)`) still allow a later check. (Reported by Sunnatulla E. in a comment on the Medium write-up.)
- AUTH-003 no longer reports a lookup that only appears inside a string, such as a code sample in rule metadata.

## 1.15.0

### Added
- AUTH-002 now covers Express, Fastify, FastAPI and Flask (function and class-based views): a `POST`/`PUT`/`PATCH`/`DELETE` route with no auth middleware, guard, dependency, decorator or in-handler check is reported. Until now these routes only showed as `UNPROTECTED` in `authwarden routes`, and the scan passed. Sign-in flows, webhooks, health checks and similar public-by-design paths are skipped; a route whose middleware is present but not recognised as auth is reported as MEDIUM with LOW confidence. Next.js `PATCH` handlers are covered as well.
- AUTH-002 details: `POST /users` (and `/accounts`, `/members`, `/customers`) is usually registration and is reported as MEDIUM with LOW confidence; password recovery, token refresh and e-mail verification paths count as public by design; an Express route registered several times is reported once, and auth middleware on an earlier registration (`app.post('/cards', requireAuth)`) covers the later ones.
- AUTH-001 treats `/private` like `/admin` and `/internal`.
- Express / Fastify middleware defined in another project file is judged by its body instead of its name: a middleware that answers 401 / 403, calls `next()` otherwise and reads the caller's identity (`security.appendUserId()`, `isAccounting()`) now makes a route `protected` without an `authIdentifiers` entry. ES imports, namespace imports and CommonJS `require` are followed.
- Validation, upload, rate-limit, CORS and body-parsing middleware no longer turn a route into `unknown`; the route is `unprotected` when nothing else guards it.
- AUTH-003 covers writes by id: `findByIdAndUpdate` / `findByIdAndDelete`, `delete` / `update` / `destroy({ where: { id } })` and Mongoose `deleteOne` / `updateOne` / `findOneAndUpdate({ _id })`.
- The coverage scorecard adds a `LIMITED` row for NestJS, Django / DRF, Connexion, Koa and Hono, whose routing is not modelled, so a clean result on those stacks is not read as "no unprotected routes". The Python row is now labelled "FastAPI / Flask".
- Dependency findings carry `package` and `packageVersion` fields.

### Added (from scanning open-source projects)
Found by reading eight open-source projects (Juice Shop, NodeGoat, dvna, node-express-boilerplate, RealWorld, full-stack-fastapi-template, microblog, VAmPI) against the scanner's output. The shapes are covered by `test/realWorldShapes.test.js`.
- SEC-011 (new rule): a session, cookie or JWT signing secret written into the code (`secret: 'keyboard cat'`, `app.config['SECRET_KEY'] = '...'`), HIGH; or used as the fallback of an environment lookup (`process.env.JWT_SECRET || '...'`, `os.environ.get('SECRET_KEY') or '...'`), MEDIUM.
- Route paths include every mount prefix above the router: Express routers mounted from another router file (`app.use('/v1', routes)` then `router.use('/auth', authRoute)`), from an array of `{ path, route }` objects, or through `Router().use(a).use(b)` chains; FastAPI `include_router` through nested routers and `prefix=settings.API_V1_STR`; Flask `register_blueprint(bp, url_prefix=...)`. Guards declared at a parent mount are inherited.
- An imported Express handler that rejects anonymous callers in its own body makes the route `protected`, also behind wrappers such as `asyncHandler(updateProfile())`.
- AUTH-003 reads a lookup whose arguments start on the following lines as one statement, and covers `find` / `findAll({ where: { id } })`, a quoted `'id'` key and MongoDB `update` / `remove({ _id: req... })`.
- SAST-007 reports `node-serialize` `unserialize()`.

- Connexion (spec-first Flask) is read: operations come from the OpenAPI document, `operationId` is matched to its handler function, and a route is `protected` when the operation declares `security` or the handler rejects callers without a token. Unprotected admin and state-changing operations are reported as AUTH-001 / AUTH-002.
- Fastify `fastify.route({ method, url, preHandler, handler })` is discovered like the shorthand methods.
- AUTH-001 treats `/_debug` like `/admin`.
- SAST-001 reports a value interpolated between quotes in a SQL string (`f"... WHERE name = '{name}'"`, `` `... WHERE name = '${name}'` ``) even when the request object is not on the line.
- AUTH-003 covers Sequelize `Model.update(values, { where: { id } })`.
- SEC-002 covers `gho_`, `ghu_`, `ghs_` and `ghr_` GitHub tokens; SEC-005 covers `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-` and `xapp-` Slack tokens.

### Changed
- SEC-007 reports a database URL with a stock password on a local host or bare service name (user and password both `postgres`, host `db`) as MEDIUM with LOW confidence instead of CRITICAL.
- CI workflows declare `permissions: contents: read` and test on Node.js 24 as well.
- LOGIC-004 (JWT verified without an algorithm list) is MEDIUM instead of HIGH: current `jsonwebtoken` versions refuse `none` and key confusion for a symmetric secret.
- IAC-001 points at the last `FROM` line (the stage that runs) and SUPPLY-001 / SUPPLY-002 at the script or dependency line, instead of line 1.

### Fixed
- Guest-only middleware (`isNotAuthenticated`), `auth.optional`, the passport login strategy (`passport.authenticate('login')`) and a bare `login()` handler are no longer read as authentication; such routes are `unprotected`, not `protected` or `unknown`.
- AUTH-006 takes a rate limiter applied where the router is mounted (`app.use('/v1/auth', authLimiter)`) or globally into account.
- LOGIC-005 no longer reports a logout route whose handler is defined in another file.
- AUTH-003 no longer reports `findByPk(user.id)`, a lookup inside `passport.deserializeUser`, or a service function that every caller in the project calls with the authenticated user's id.
- SAST-009 no longer reports an MD5 digest used for a Gravatar URL, ETag, cache key or checksum.
- AUTH-003 no longer takes values passed to `res.render(...)` (`userId: req.user.id`) for an ownership check.
- A directory named `env` was always skipped as a Python virtualenv, hiding `config/env/*.js`; it is now skipped only when it is a virtualenv.
- Express routes declared as a `router.route('/x')` chain starting on its own line (`router\n  .route('/x')\n  .get(...)`) were not discovered at all.
- AUTH-003 skips seed, migration and fixture scripts.
- AUTH-003 no longer takes an owner word for an ownership check when it is the client-supplied key itself (`findById(req.params.userId)`), part of a route path (`'/users/:userId'`), on a log line, or a dependency that only authenticates (`user=Depends(get_current_user)`). A property such as `title:` on the query line no longer hides the finding.
- `--online` dropped all but one finding when an advisory covered several packages in the same lockfile (for example `lodash` and `lodash-es`).
- `authwarden scan <file>.json` read the target file as the configuration file, so keys such as `ignoreRules` in it suppressed its own findings; scanning a single source file printed a config parse warning.
- An unknown option (`--stagd`) or a value option without its value (`--fail-on`) now stops with exit code 2 instead of being ignored.
- `FORCE_COLOR=0` and `FORCE_COLOR=false` turn colour off instead of on.

### Upgrade notes
- Expect new AUTH-002 and AUTH-003 findings on existing projects. Use a baseline (`--save-baseline`) to adopt them gradually, or an `authwarden-disable-line` comment for endpoints that are public by design.

## 1.14.3

### Fixed
- AUTH-003 is a LOW hint, not a HIGH finding, when the lookup sits in a helper and every call to it in the same file checks ownership right after (`const order = await loadOrder(id); if (order.userId !== req.user.id) …`). 1.14.2 reported these HIGH because its window stops at the function that runs the query. Only helpers that cannot be routed to or called from another file count: a non-exported function, a `private` or `#private` method, or a `_private` Python function, with no decorator and no request parameter. Endpoints, exported or public functions, overloads, and helpers passed by reference (`router.get(path, getOrder)`) stay HIGH. (Reported by Sunnatulla E. in a comment on the Medium write-up.)
- AUTH-003 reads ownership checks from the handler around a callback passed to `transaction`, `then`/`catch`/`finally`, an array iterator or `Promise.all`, so a lookup inside `sequelize.transaction(async (t) => …)` is no longer reported when the handler checks the owner. Route, socket and queue callbacks keep their own scope.

## 1.14.2

### Fixed
- AUTH-003 no longer treats ownership words in neighbouring code as an owner check. It used to read a fixed window of about 10 lines above and 15 below the query, so a `req.user` in another route of the same file could hide an unscoped `findOne({ where: { id } })`. The window is now cut to the function that runs the query, in JavaScript/TypeScript, Java, C#, Go, PHP and Python, and a long handler does not widen it. (Reported by Sunnatulla E. in a comment on the Medium write-up.)

## 1.14.1

### Added
- `.pre-commit-hooks.yaml`: use AuthWarden from the [pre-commit](https://pre-commit.com) framework (`id: authwarden`). The hook runs the published npm package, like `init-hook`.
- [docs/case-studies.md](docs/case-studies.md): results on OWASP Juice Shop, OWASP crAPI and VAmPI compared with their documented vulnerabilities, misses and false positives included.

### Fixed
- Taint tracking follows TypeScript-annotated declarations (`let criteria: any = req.query.q`). The Juice Shop product-search SQL injection is now reported.
- AUTH-003 recognises Sequelize/TypeORM `findOne({ where: { id } })` and Django `Model.objects.get/filter(id=<variable>)`. Juice Shop's basket and crAPI's mechanic-report BOLA are now reported.

### Changed
- README: the "Why AuthWarden" section no longer makes claims about other tools' history, and links to the case study.

## 1.14.0

### Changed
- `init-hook` writes a pre-commit hook that runs the npm package (`npx --yes authwarden-cli`) instead of fetching the GitHub source on every commit. Existing hooks keep working.
- The README installs from npm: `npx authwarden-cli`, `npm install -g authwarden-cli`.
- The offline CVE snapshot is refreshed: 730 advisories for 31 packages, generated 2026-12-09.

### Fixed
- `.github/`, `.gitlab/` and other directories whose names start with `.git` are scanned again; only `.git` itself is skipped. Secrets in CI workflow files were not reported.
- `.vscode/` is scanned, so MCP servers declared in `.vscode/mcp.json` are audited.
- `ignorePaths` matches whole path segments: `"test"` no longer hides `src/latest/` or `contest/`.
- `--verify` reads the body of Slack's `auth.test` response. A revoked or invalid token is no longer reported as active, since Slack returns HTTP 200 with `"ok": false` for those.
- Version comparison treats a missing part as 0 and keeps comparing the parts after it. For example, `4.0` is now lower than `4.0.0.1`, so an advisory fixed in `4.0.0.1` is reported for `4.0`.
- `--online` suggests the fixed version of the affected range that contains the installed version, instead of the first fixed version in the advisory.
- A baseline entry suppresses one finding. A new copy of a baselined line in the same file is reported.
- A `baseline` path set in `.authwardenrc.json` is resolved relative to that file, so `authwarden scan ../repo` finds it.
- Watch mode re-scans after a change saved during a running scan, instead of dropping the change.
- NuGet lockfiles (`packages.lock.json`, `Directory.Packages.props`) appear in the detected stack.

### Security
- Long OpenAI keys (`sk-proj-…`, about 164 characters with inner dashes) are masked in full. Before, SEC-003 stopped at 80 characters, so the rest of the key appeared in snippets, SARIF and HTML reports.
- A connection-string password that contains spaces is masked in full.
- SAST, TAINT, LOGIC and custom-rule findings no longer print secrets. A secret found on a line is masked in every other finding's snippet and data-flow code. A baseline entry for such a line no longer matches, because its snippet changed.
- The terminal and Markdown reports print control characters from scanned files as visible `\xNN` text. Before, a repository could hide findings with ANSI escape codes, even with `--untrusted`.
- SEC-007 (ADO.NET connection strings) no longer backtracks for seconds on long lines that have `Server=` and `User` but no password. 60 repeated connection strings on one line took 4.3 s and now take 1 ms.

### Fixed: missed routes and secrets
- ASP.NET Core actions with nullable, array or nested generic return types, `virtual`/`override`/`new`/`sealed` modifiers, or attribute lists such as `[HttpPost("x"), AllowAnonymous]` are inventoried and checked.
- `[controller]` and `[action]` in ASP.NET Core route templates are replaced with the controller and action names. `AdminController` with `[Route("api/[controller]")]` is now `/api/Admin/...` and gets the admin-route check. Baseline entries for these routes will not match.
- Express and Fastify routes on variables with other names (`const adminRouter = express.Router()`, `const server = Fastify()`) are inventoried and checked.
- Stripe live keys longer than 34 characters (current `sk_live_51...` keys), generic secrets longer than 80 characters, and PGP private key blocks are detected.
- Go raw strings (backticks) and a regex right after `=>` in JavaScript no longer hide the rest of the file from every engine.
- SAST-002 covers Python `os.system`, `os.popen`, `subprocess.getoutput`, and `subprocess.*` calls with `shell=True` when they receive request input.
- package-lock v1 nested dependencies are checked.
- MCP-001 judges each MCP server on its own. Before, a `docker` server anywhere in the file hid an unsandboxed shell server.
- IAC-006 flags `acl = "public-read-write"`.
- SPEC-001 works with OpenAPI YAML indented by four spaces.
- SUPPLY-002 flags GitHub shorthand (`org/repo#ref`), `git://`, `git@`, `gitlab:`, `bitbucket:` and `gist:` dependencies.

### Fixed: false findings and wrong locations
- Dependency findings point at the line that declares the package. Before, they pointed at the first line containing its name, so `"ip"` in a description or `flask-cors` above `flask` took the finding and inline ignores had no effect. Baseline entries for these findings may stop matching.
- go.mod: only `require` entries are dependencies, and `replace` targets are applied. `exclude`, `retract` and the left side of `replace` no longer produce CVE findings.
- Reachability counts imports from `bin/` outside .NET projects, and side-effect imports such as `import 'pkg'`.
- MCP-003 ignores env values that only reference a variable (`${GITHUB_TOKEN}`, `${env:X}`, `${input:x}`).
- IAC-002 no longer fires on `| sha256sum` and other pipes into commands whose name starts with "sh".
- SPEC-003 no longer treats parameter names such as `author` as credentials.
- SUPPLY-001 no longer matches script names such as `fetch-prebuilt.js`.
- SAST-007 no longer flags `yaml.load` with `SafeLoader`, `CSafeLoader` or `BaseLoader`.
- Taint tracking is scoped to the enclosing block. A reassignment to a constant clears taint. `path.basename` counts as a sanitiser for file sinks, numeric casts count for all sinks, and `encodeURIComponent` counts for HTTP sinks. TAINT findings that crossed function boundaries are gone. A `var` declared inside a block and used after it is no longer tracked.
- LOGIC-002 reports a check-then-act once, on the line of the check. Before, it reported every line up to nine lines above.
- A generic SEC-010 finding is dropped when a provider rule already reported the same secret on that line.
- SARIF `artifactLocation.uri` is percent-encoded, so paths with spaces, `#` or `?` are valid.
- SAST rules match the comment-free code: a rule name in a trailing comment, a `/* ... */` block or a Python docstring no longer produces a finding.
- SAST-008 counts `verify=False` only in Python. JavaScript or C# `const verify = false` is no longer reported.
- Taint tracking scopes `var` to its function, so a `var` set inside an `if` and used after it is tracked again (`let` and `const` stay block-scoped).
- `--output=reports/a=b.html` (and other `--flag=value` forms) keep everything after the first `=`.
- `init-hook` installs into the directory git actually runs hooks from: `core.hooksPath` when set, and the main repository's hooks from a linked worktree. Outside a repository it says so instead of pointing at `.git`.

### Performance
- The SAST engine took 23 s on a 2 MB JavaScript file and now takes 0.17 s.
- Dependency line lookup is indexed once per file. A `package-lock.json` with 20,000 packages took 22 s to parse and now takes about 0.1 s.

### Fixed: routes wrongly reported as protected
- Pages Router handlers that branch on `const { method } = req; if (method === 'POST')` are judged per method. A check in the POST branch no longer protects the DELETE branch.
- In `const { data: { user } } = await supabase.auth.getUser()`, only `user` holds the caller's identity. A later `if (!data)` on an unrelated query result is no longer taken as an auth check.
- FastAPI `from . import users` resolves to the module next to the importing file. Before, it resolved to the first `users.py` anywhere in the project, so `include_router` prefixes and dependencies attached to the wrong router.

### Fixed: routes wrongly reported as unprotected
- Express `router.route(p).all(requireAuth).get(...)` protects the verbs chained after `.all()`.
- Flask views with a comment on the `def` line, or in CRLF files, keep their in-view auth check. A one-line `def f(): return x` body no longer runs into the next function.
- A TypeScript return type such as `): Promise<{ ok: boolean }> {` is no longer taken for the function body.

## 1.13.1

### Fixed
- A login handler that calls `authenticate()` to check credentials (for example `passport.authenticate('local', ...)` on `/api/login`) is no longer labelled `protected`. Login, sign-in and token endpoints exchange credentials; they do not guard the route. ([#3](https://github.com/manhnv-vnext/authwarden/issues/3), [#8](https://github.com/manhnv-vnext/authwarden/pull/8). Thanks to @rishav-raj-genx for the first community contribution.)

## 1.13.0

A fifth adversarial review measured the rule change in 1.12.0. It used the same method as the previous round: idioms from library documentation, written in one pass. This time it recorded every case, right or wrong:

| | 1.11.1 (round 4) | 1.12.0 (round 5) |
|---|---:|---:|
| Cases the scanner got right | 0 of 36 | 21 of 40 |
| Reported `protected` without real auth | 29 | 8 |
| Wrongly reported unprotected | 2 | 8 |
| Super-linear inputs | 6 | 0 |

The rule change worked, but the stricter polarity rule rejected some official examples. This release fixes all 20 failing cases (`test/labelReview5.test.js`).

### Fixed: routes wrongly reported as protected
- A rejection must stop the handler. `if (!req.user) { res.status(401).json(...) }` without `return` lets the code below run.
- `jwt.verify(token, key, (err, user) => { ...; next() })` counts only if the callback rejects on `err`.
- `verifyIdToken(t).then(...).catch(log)` and `jwtVerify(...).catch(() => null)` swallow the failure, so they are not guards.
- Middleware declared in the same file is judged by its body, not its name. `authenticateToken` that always calls `next()` is not a guard.
- `ensureLoggedOut()` and similar guest-only middleware are not guards.
- `getAuth().getUser(uid)` is a lookup of another account, not the caller.
- `expressjwt(...).unless({ method: ['GET'] })` exempts those methods.
- FastAPI `Depends(oauth2_scheme)` (and other bare security schemes) only requires the header to be present. It counts only through a dependency that validates the token, such as `get_current_user`.

### Fixed: routes wrongly reported as unprotected
- The documented positive forms are recognised again:
  - `if (req.auth) return data; return 401` (Auth.js);
  - `if (session) { ... } else { 401 }` (next-auth Pages Router);
  - `if (req.isAuthenticated()) return next(); res.redirect('/login')` (Passport).
- iron-session `session.isLoggedIn` and express-session `req.session.loggedin` are identity checks.
- Next.js middleware that hands every request to an imported helper (Supabase `updateSession(request)`) is analysed through that helper.
- Flask:
  - checks inside the view (`if not current_user.is_authenticated: return login_manager.unauthorized()`);
  - `@roles_accepted` and `@permissions_required`.
- `app.all('/admin/*', requireAuth)` is a guard for every method under the path.
- Spring:
  - `@RequestMapping(method = RequestMethod.DELETE)` is a DELETE route, so method-specific rules apply to it;
  - a static-imported `antMatcher("...")` inside `requestMatchers(...)` no longer scopes the whole chain.

### Fixed: routes missing from the inventory
- `router.route('/x').get(...).delete(...)` chains, including calls whose only argument is a guard. This affects Juice Shop's `server.ts`.
- Flask class-based views (`MethodView` registered with `add_url_rule`), with their `decorators`.

## 1.12.0

This release follows a fourth adversarial review of the route labelling. The review reproduced 42 problems, written mostly from idioms in library documentation:
- 29 routes reported as `protected` without real auth;
- 5 routes missing from the inventory;
- 2 routes wrongly reported as `unprotected`;
- 6 inputs with super-linear scan time.

Every case is a regression test (`test/labelReview4.test.js`). The rate of new false-`protected` cases has not dropped across rounds (35, 37, 29), so this release changes the rules instead of adding exceptions. The README now says so.

### Changed: how a handler check is judged
- **Polarity.** A check counts only when an `if` tests that the caller is *not* allowed and the branch rejects. That means `!session`, `user == null`, `role !== 'admin'`, or a credential compared with a secret. `if (session?.user) { personalise }` and `if (session && session.user.banned) return 403` let anonymous callers through and no longer count.
- **Rejection.** `return next()` passes the request on and is not a rejection.
- **Credentials.** Checking only that a token or header is present (`if (!token)` followed by `jwt.decode`) is not authentication.
- **Swallowed errors.** `jwt.verify`, `verifyToken()` and similar count only when their error is not swallowed by a `try/catch`. The common "attach the user if the token is valid" middleware is not a guard.
- **Lookups.** Lookups such as `getUser(email)` and `ensureUser(email)` are not the caller.
- **Identity readers.** `validateSession()` (Lucia) reads the caller; it does not reject.
- **Per branch.** A check inside one branch of a Pages Router handler (`if (req.method === 'POST')`, `case 'POST':`) protects that method only.

### Fixed: routes wrongly reported as protected
- **Express**
  - These are not guards: `currentUser` (it decodes and never rejects), `clerkMiddleware()` from `@clerk/express`, `passport.authenticate([..., 'anonymous'])`, and anything with "optional" in its name, such as `withOptionalAuth`.
  - `.unless({ custom })` makes the guard's coverage unknown.
  - A guard inside one function no longer covers mounts elsewhere in the file.
  - Inline `app.use('/v1', require('./routes/admin'))` mounts are counted, so an unguarded second mount is seen.
- **Next.js middleware**
  - Conditions built from arrays (`PUBLIC.some(p => pathname.startsWith(p))`, `list.includes(pathname)`) and from variables (`const isProtected = ...`) are read.
  - A condition on the path that cannot be read, such as a regex `.test(pathname)`, makes the route `unknown`.
- **Flask**
  - A `before_request` hook counts only when it tests the caller negatively (`not current_user.is_authenticated`, `g.user is None`) and rejects with 401/403 or a redirect. CSRF checks and 429 rate limits do not count.
  - Paths the hook lets through first are exempt.
  - `@jwt_required(optional=True)` written across several lines is recognised as optional.
- **Spring**
  - `requestMatchers(HttpMethod.POST, ...)` rules apply to that method only.
  - `securityMatchers(m -> m.requestMatchers(...))` scopes are read.
  - `@PreAuthorize` / `@Secured` / `@RolesAllowed` count only when the matching method security is enabled (`@EnableMethodSecurity`, `securedEnabled`, `jsr250Enabled`). Otherwise the route is `unknown`.
- **ASP.NET Core**
  - `.RequireAuthorization()` on an extension method no longer covers endpoints mapped on the outer builder rather than on the group the method returns.

### Fixed: routes missing from the inventory
- App Router `route.ts` files anywhere under `app/`, not only `app/api/`.
- `export { handler as POST }`.
- Server actions declared as `export const x = async () => {}`.
- Flask blueprints imported with a relative import (`from . import bp`), including their `before_request` hooks.
- ASP.NET actions with extra attribute arguments, such as `[HttpDelete("{id}", Name = "DeleteUser")]`.

### Fixed: noise
- Spring `requestMatchers(HttpMethod.GET, ...).permitAll()` no longer makes `POST` on the same path public.
- An imported Flask blueprint keeps the guard of its `before_request` hook.

### Fixed: hangs
- Next.js matchers with more than three unbounded wildcards are not compiled; the route becomes `unknown`.
- Several quadratic scans now use bounded windows or memoisation:
  - C# class headers;
  - extension-method discovery;
  - Python imported routers;
  - identical Express guards.

## 1.11.1

### Fixed
- **GitHub Action**: `action.yml` declared `runs.using: node20`, which GitHub removed from Actions runners in September 2026. It now runs on `node24`. A CI job runs the Action from the repository and checks its SARIF output.
- **LICENSE**: the file held a shortened Apache 2.0 text. Definitions were missing and the patent and warranty clauses were cut short, so GitHub could not detect the license. It is now the full, unmodified Apache 2.0 text.

### Changed
- README:
  - The GitHub Actions example uses the Action directly (`uses: manhnv-vnext/authwarden@v1`), with `untrusted` set for pull requests from forks.
  - Removed the star call-to-action and the star-history chart.
  - Added a note that this project is not the `authwarden` package on npm.
- A moving `v1` tag now points to the latest 1.x release.

## 1.11.0

This release adds Next.js Pages Router and Flask route support. It also fixes everything a third independent review of the route labelling found. That review tested 1.10.0 with new fixtures and reproduced 43 problems:
- 37 routes reported as `protected` without real auth;
- 3 inputs that made a scan run for minutes;
- 3 cases of noise.

Every case is a regression test (`test/labelReview3.test.js`). The hang cases run in a child process with a time limit.

### Added
- **Next.js Pages Router** (`pages/api/**`, `src/pages/api/**`)
  - The default-exported handler is analysed, as are auth wrappers such as `withApiAuthRequired`.
  - `req.method` branches become separate routes.
  - A branch that only hands off to an imported function (`case 'DELETE': return deleteComment(req, res)`) is judged by that function's body.
- **Flask**
  - `@app.route` / `@bp.route` with `methods=[...]`, and blueprints with `url_prefix`.
  - Blueprints declared in another module (`from app.main import bp`).
  - `@login_required` / `@jwt_required()` decorators.
  - A rejecting `@bp.before_request` hook.
- **Python routers imported from another module**: FastAPI and Flask routers are recognised, with their prefix.
- **Express**: `restrictTo('admin')`-style middleware is recognised.

### Fixed: routes wrongly reported as protected
- **Handler bodies**
  - A rejection counts only when it sits in an `if` whose condition tests the caller's identity.
  - Reading `auth()` and later calling `redirect()` or throwing for another reason no longer counts. Neither does looking up another user (`getUser(params.id)`).
  - Calls such as `validateUserInput()`, `authorizePayment()` and `checkUserExists()` are not treated as auth.
- **Express and Fastify**
  - Inline `app.use` middleware is judged by what it does. `res.locals.currentUser = req.user` and "decode the token if present" are not guards.
  - These are honoured: `auth({ authRequired: false })`, `expressjwt(...).unless({ path })` and `credentialsRequired: false`.
  - A guard on one router no longer covers mounts on another receiver.
  - Fastify route schemas that mention an `authorization` header are not auth; only hook keys such as `onRequest` and `preHandler` count.
  - `validateUser` (an express-validator chain) is not an auth name.
  - `x:// requireAuth(req)` is now masked as a comment.
- **Next.js**
  - Path conditions in middleware are classified by what their branch does. `if (pathname.startsWith('/api/public')) return NextResponse.next()` and Clerk's `!isPublicRoute(req)` exempt those paths.
  - An A/B-test cookie read followed by a rewrite is not auth.
  - Matcher entries with `has`/`missing` give `unknown`.
  - A root `middleware.ts` is not applied to `src/app` routes.
  - Auth.js v5 `export const POST = auth(handler)` counts only if the handler checks `req.auth`.
- **FastAPI and Flask**
  - `get_current_settings`, `check_user_agent` and `get_current_user_or_none` are not auth.
  - `HTTPBearer(auto_error=False)` and `@jwt_required(optional=True)` are optional.
  - `include_router` dependencies apply to that router variable only, not to sibling routers in the same module.
- **ASP.NET Core**
  - `[AllowAnonymous]` inherited from a base class or written in an attribute list (`[ApiController, AllowAnonymous]`) wins.
  - Base classes resolve within the same project first.
  - An extension method's guard covers only endpoints inside that method, and only when every call site is chained with `.RequireAuthorization()`.
- **Spring**
  - Filter chains are evaluated in `@Order` with their rules in order, and a chain that permits everything counts.
  - A method-level `@PreAuthorize("permitAll()")` overrides the class-level annotation.
  - `@Secured("ROLE_ANONYMOUS")` permits anonymous callers.
  - Mapping paths given as constants (`Paths.ADMIN`) are resolved project-wide.
  - Security configuration under test directories is ignored.
  - `{*path}` patterns are supported.

### Fixed: noise and hangs
- `@Secured({"ROLE_ADMIN"})` before a mapping is read, and multi-path mappings (`@GetMapping({"/a", "/b"})`) produce one route per path.
- A nested class inside an `[Authorize]` controller no longer takes over the controller's actions.
- Express prefixes match case-insensitively.
- Routes in `.cjs` files are now scanned.
- TypeScript-annotated identity variables (`const user: User = await getUser(token)`) are followed into their check.
- Hangs:
  - A repository-supplied matcher such as `(a+)+` is no longer compiled.
  - Spring patterns are matched segment by segment instead of by regex.
  - Minimal-API group resolution is memoised. 12,000 endpoints in one file previously took more than 30 s.

### Behaviour changes for existing users
- More routes become `unprotected` or `unknown` where earlier versions were too generous. Expect more AUTH-001, AUTH-002 and AUTH-004 findings.
- Projects using the Pages Router or Flask now get route inventory and findings where they got none before.

## 1.10.0

This release follows a second independent review, aimed only at how routes are labelled `protected`, `unprotected` or `unknown`. The reviewer reproduced 42 wrongly labelled routes. In 35 of them a route without real auth was reported as `protected`, a silent miss. Every case is now a regression test (`test/labelReview.test.js`). Results on the eight public validation projects were compared before and after.

### Fixed: routes wrongly reported as protected
- **Next.js middleware**
  - Middleware counts only when it rejects requests (redirect, 401/403, `auth.protect()`). A default `clerkMiddleware()` protects nothing.
  - Path checks inside the middleware (`pathname.startsWith`, `createRouteMatcher`) limit which routes it covers.
  - `matcher` entries are evaluated as Next.js path patterns. Exact paths, groups such as `/(a|b)/:path*`, and negative lookaheads containing character classes are now read correctly.
  - A `middleware.ts` that Next.js would not load, such as `app/middleware.ts`, is ignored.
- **Express and Fastify**
  - A guard covers only routes in the same block, so it does not reach another function's router or leak out of a Fastify plugin.
  - Array, regex and wildcard `app.use` prefixes are respected.
  - These are no longer counted as guards: `auth.optional`, `{ config: { auth: false } }`, `body('x').isJWT()`, `passport.authenticate('session')` and express-session's `sessionMiddleware`.
  - An imported login router named `auth` is no longer taken for a guard.
- **Handler bodies**
  - Reading the caller is no longer enough. A handler counts as protected when it calls something that rejects by itself, or when it reads the caller's identity and then rejects the request.
  - These no longer count: logging `req.user`, an unchecked `getSession()`, `supabase.auth.admin.*` and `admin.auth().createUser()`.
  - `export const GET = listUsers` no longer borrows a neighbouring export's wrapper or body. The named function is analysed instead.
- **FastAPI**
  - Dependency names are matched by word, so `get_author_service` and `get_admin_settings` are not auth.
  - `get_current_user_optional` and other `optional` dependencies do not count.
- **ASP.NET Core**
  - `[AllowAnonymous]` on the controller overrides `[Authorize]` on an action.
  - Minimal-API groups resolve to their nearest declaration, so two methods that both name a variable `group` no longer share auth.
  - `FallbackPolicy = null` followed by a `DefaultPolicy` no longer counts as a fallback policy.
  - C# 11 raw strings (`"""`) are masked, so text inside them is no longer read as code.
- **Spring**
  - Each `SecurityFilterChain` is read separately, per module.
  - `securityMatcher` scopes, `web.ignoring()`, `permitAll()` through constants, and Ant patterns with mid-path wildcards are all respected.
  - `@PreAuthorize("permitAll()")` does not count as a restriction.
  - A route is `unknown` when a pattern cannot be resolved.

### Fixed: routes wrongly reported as unprotected
- `export { default } from 'next-auth/middleware'` is recognised.
- Express: `const requireAuth = require('./requireAuth'); app.use(requireAuth)` guards routers mounted after it, and `router.use('/admin/*', auth)` covers `/admin/...`.
- FastAPI: `include_router(..., dependencies=[Depends(...)])` in another file protects the router's routes.
- ASP.NET: `[Authorize]` inherited from a base controller, and nested minimal-API groups, are recognised.
- Flask `@app.get` / `@app.post` routes with `@login_required` or `@jwt_required` are recognised.

### Improved
- Route paths now include the Express mount prefix, the FastAPI `include_router` prefix and the minimal-API group prefix. For example, eShop's `/items` is now `/api/catalog/items`.
- Next.js routes and Spring routes can be `unknown`. Their findings then carry `confidence: LOW`.
- Large files no longer hit a quadratic line lookup: 20,000 routes in one file took 13 s and now take 0.3 s.
- Watch mode works where recursive `fs.watch` is unavailable (Linux on Node 18) by watching each directory. It now also re-scans when manifests and lockfiles change.
- README comparison table: claims about other tools that could not be verified were replaced by "—" or a qualified ⚠️.

### Behaviour changes for existing users
- More routes become `unprotected` or `unknown`, so expect more AUTH-001, AUTH-002 and AUTH-004 findings where earlier versions were too generous.
- Route paths in the inventory and in finding titles change where a prefix is now applied. Baselines are not affected, because fingerprints use the rule, file and snippet.

## 1.9.0

This release follows an independent review of 1.8.0 and a run against eight public projects. Most of it makes the tool safer to rely on rather than adding features.

### Security
- A config file inside the scanned directory can no longer set `output` (arbitrary file write), `watch` (hang) or `verify` / `online` (network access). These are accepted only on the command line or through `--config`.
- New `--untrusted` mode for pull requests from forks: ignores the repository's config, custom rules, inline suppressions and `.gitignore`.
- Custom rules run in a worker thread with a time limit, so a catastrophic regex cannot hang the scan; rule ids and severities are validated, and one invalid rule no longer drops the others.
- HTML report: a custom rule's `severity` could inject markup. Markdown report and `$GITHUB_STEP_SUMMARY`: snippet, file name and title could break out of their context. Both are escaped now.
- Secret snippets leaked in JSON, Markdown and baseline files: only the first occurrence of one secret per line was masked, private key bodies on one line were printed, and short connection-string passwords stayed visible. Every secret on a line is masked now.
- Symbolic links are no longer followed (they could pull files from outside the scanned tree into the report).

### Fixed: routes wrongly reported as protected
- Auth detection matched loose substrings (`auth`, `token`, `session`, `protect`, `security`) in raw text, so a CORS origin string, `csrfProtection`, a variable named `author`, a word in the route path or a TODO comment made a route "protected". It now requires an auth identifier in real code: comments and string contents are removed first.
- The comment stripper treated `/*` inside a regex literal as a block comment, hiding the rest of the file, and a backtick in a regex literal as a template string. Source masking was rewritten to understand regex literals, template literals, Python docstrings and C# verbatim strings.
- Next.js: `export function GET` and `export const POST = ...` handlers were not discovered; a handler's auth check no longer leaks into the next handler; a middleware that only mentions auth in a comment no longer protects routes.
- FastAPI: only the decorator arguments and the function parameters are examined, and annotated dependencies (`current_user: CurrentUser`) are recognised.
- ASP.NET Core: commented-out fallback policies are ignored; a policy in one project no longer protects another; `.AllowAnonymous()` after a lambda with statements is honoured; each controller class in a file gets its own attributes and route; endpoints mapped by an extension method chained with `.RequireAuthorization()` are recognised.
- Spring: `permitAll()` matchers are excluded from the global `authenticated()` rule; mappings with named attributes and package-private methods are discovered.
- Express: a router mounted both publicly and behind auth is no longer treated as protected; Express route detection no longer runs on Python files.

### Fixed: other
- `--staged` scanned nothing when the target was a subdirectory, scanned the working tree instead of the staged content, and skipped non-ASCII file names. It now scans a snapshot of the git index.
- Offline SCA missed: single-line `require` in `go.mod`, extras and spaces in `requirements.txt`, Maven versions set through properties, NuGet `Version` on a following line or as a child element, pnpm v5 keys, yarn aliases and `composer.lock`. It over-reported `package.json` ranges when a lockfile resolved a fixed version, and truncated Go pseudo-versions. Manifest parsing is now shared with the OSV.dev lookup.
- `SAST-001` fired on the word "delete" next to request input; it now requires SQL statement shape. `SAST-004` fired on any variable named `url` or `uri`; it now requires request input or a name that says the value comes from outside.
- `AUTH-003` fired on repository method declarations.
- A `.gitignore` line `*` disabled the scan. Inline suppression matched the marker anywhere on the line, including inside a string; it now has to be in a comment.
- In test and example files, the words "fake", "dummy" or "placeholder" anywhere in the file suppressed every secret in it; now only the line that says so is skipped.
- CLI: unknown `--format` / `--fail-on` values and a missing `--config` file are errors (exit 2) instead of silent fallbacks; a config file containing `null` no longer crashes; `init-hook` no longer overwrites an existing hook and the hook runs this tool from its GitHub source.

### Added
- Route state `unknown` (middleware present but not recognised as auth) and the `authIdentifiers` config option to name project-specific auth middleware. Findings on such routes carry `confidence: LOW`.
- Suppression counts (`stats.suppressed`) and scan warnings (`stats.warnings`) in every report.
- 19 corpus cases taken from the review and from real projects (89 in total).

### Changed (may affect existing users)
- Expect more `AUTH-001` findings where an earlier version accepted a loosely matching word as auth, and fewer where auth is declared one level up.
- `routes[].auth` can be `unknown`; `stats.routes` gains an `unknown` count.
- Baseline fingerprints of `SEC-007` and `SEC-008` findings change because their snippets are masked differently; regenerate baselines that contain them.
- README no longer claims Django or Go route support, which never existed.

## 1.8.0

### Fixed
- Offline CVE database was hand-written with a single "fixed version" per entry; checked against OSV.dev, 25 of 30 entries had wrong ranges or did not exist for that package (for example lodash 4.17.20 was reported for CVE-2020-8203, fixed in 4.17.19). It is now a generated OSV.dev snapshot (`src/data/cve-db.json`, 684 advisories for 31 packages) matched by real affected ranges, and one package version can report several advisories. Severities now come from the advisory.
- Piped output larger than the pipe buffer was truncated (`authwarden scan . --format json | jq`) because the process exited before stdout flushed.
- Express route analysis treated the handler as middleware, so a handler named `sessionHandler.x` or `authController.y` made the route look protected. Only arguments between the path and the handler count now, plus wrapper calls such as `requireAuth(handler)`.
- Commented-out Express routes and route-looking text inside string literals were listed as routes.
- `isLoggedIn` / `ensureLoggedIn` / `login_required` and deny-all guards were not recognised as auth.
- `AUTH-003` no longer flags lookups keyed by the caller's own identity (`findByPk(loggedInUser.data.id)`).
- `SEC-007` no longer flags connection strings whose password is a template placeholder.
- `TAINT-002` no longer flags a tainted value passed as a bound parameter next to a literal SQL string.
- `SAST-004` no longer flags calls to a configured or constant URL with no request input on the line.

### Added
- `yarn.lock` (v1 and Berry), `pnpm-lock.yaml` (v5 to v9) and `poetry.lock` support, offline and with `--online`.
- Fastify routes and `addHook` auth guards in the route inventory.
- Cross-file Express guards: a router module mounted behind auth (`app.use(requireAuth); app.use(adminRouter)`) is treated as protected.
- Auth checks inside an inline handler body (`if (!req.user?.isAdmin) return res.sendStatus(403)`).
- `AUTH-003` covers Prisma `findUnique` / `findFirst` by id; `LOGIC-004` covers `jwt.verify(token, process.env.SECRET)`.
- `npm run bench`: labelled regression corpus (70 cases) with per-rule precision and recall; `npm test` fails when a case changes outcome.
- `npm run update-cve-db`: regenerates the offline snapshot from OSV.dev.

### Changed
- Projects with outdated dependencies will see more SCA findings than before, because every advisory for an affected version is reported instead of one per package.

## 1.7.0

### Security
- Raw secret values are no longer written to JSON reports. `rawSecret` is kept in memory only for `--verify`, and verification results are attached to the finding instead of a map keyed by the secret.

### Added
- `authwarden routes [path]`: route inventory listing every discovered endpoint, whether auth was detected, and the evidence. Also available as `routes` and `stats.routes` in JSON output.
- Upstream auth detection, removing a large class of false positives: Express `router.use(auth)` / `app.use('/prefix', auth)`, Next.js `middleware.ts` (including `matcher` patterns), FastAPI router `dependencies`, ASP.NET Core fallback policy and `MapControllers().RequireAuthorization()`, Spring `SecurityFilterChain` with `anyRequest().authenticated()`.
- FastAPI `APIRouter(prefix=...)` is applied to route paths, so admin routers are recognised.
- `--online`: opt-in lookup of pinned dependency versions on OSV.dev (npm, PyPI, Go, Maven, NuGet, Packagist). Sends only ecosystem, package name and version. Off by default.
- `MCP-005`: hidden, model-directed instructions in MCP tool descriptions (tool poisoning).
- `allowSecrets` config option: regex allowlist for known non-sensitive keys.
- Every finding carries `confidence`, `cwe` and `category` from a central rule catalog (`src/rules/catalog.js`).
- SARIF: CWE tags, `security-severity`, `precision`, `helpUri` and line-independent `partialFingerprints`.

### Fixed
- Business-logic and BOLA rules skipped any line containing `//`, including lines with a URL or a trailing comment. Rules now run on comment-stripped code.
- Test-directory detection matched substrings, so code under `latest/` or `contest/` was skipped. It now matches path segments.
- Spring scanner reported the controller class itself as an endpoint when it had a class-level `@RequestMapping`.
- MCP findings were always reported at line 1; they now point at the offending line, and secret values are redacted in the snippet.
- Version string was hardcoded in several files; it is now read from `package.json`.

### Changed
- README claims aligned with the implementation: reachability is described as an import-level check, unverified speed and noise-reduction figures were removed, and the comparison table states that matching is pattern-based.
- Files are read once per scan and shared between engines.
- `verifiedMap` was removed from the scan result; use `finding.verification`.
