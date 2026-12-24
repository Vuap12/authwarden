<div align="center">

<img src="assets/banner.svg" alt="AuthWarden Banner" width="100%" />

<br/>
<br/>

[![CI](https://github.com/manhnv-vnext/authwarden/actions/workflows/ci.yml/badge.svg)](https://github.com/manhnv-vnext/authwarden/actions/workflows/ci.yml)
[![Security Scan](https://github.com/manhnv-vnext/authwarden/actions/workflows/security-scan.yml/badge.svg)](https://github.com/manhnv-vnext/authwarden/actions/workflows/security-scan.yml)
[![GitHub stars](https://badgen.net/github/stars/manhnv-vnext/authwarden)](https://github.com/manhnv-vnext/authwarden/stargazers)
[![GitHub forks](https://badgen.net/github/forks/manhnv-vnext/authwarden)](https://github.com/manhnv-vnext/authwarden/network/members)
[![npm](https://badgen.net/npm/v/authwarden-cli)](https://www.npmjs.com/package/authwarden-cli)
[![GitHub Marketplace](assets/badges/marketplace.svg)](https://github.com/marketplace/actions/authwarden-security-scanner)
[![License](assets/badges/license.svg)](LICENSE)
[![Zero Dependencies](assets/badges/dependencies.svg)](package.json)
[![Node](assets/badges/node.svg)](https://nodejs.org)

<p align="center">
  <b>Zero-dependency static analysis focused on missing authorization in modern Web APIs (unprotected routes, BOLA/IDOR), with supporting checks for business logic, secrets, dependencies and AI agent / MCP configs.</b><br/>
  Runs anywhere Node.js 18+ is installed. Pattern-based, so it is fast and works offline; findings carry a confidence level and are meant to be triaged.
</p>

> Published on npm as [`authwarden-cli`](https://www.npmjs.com/package/authwarden-cli). Not related to the `authwarden` package on npm.

<br/>

[⚡ Quickstart](#-quickstart) • [🎯 Why AuthWarden?](#-why-authwarden) • [✨ Key Capabilities](#-key-capabilities) • [📊 Comparison](#-comparison-with-existing-tools) • [🛠️ CI/CD & Pre-commit](#cicd) • [📜 Rule Catalog](#-rule-catalog)

<br/>

<img src="assets/terminal-demo.svg" alt="AuthWarden Terminal Demo" width="100%" style="max-width: 940px;" />

</div>

---

## ⚡ Quickstart

No installation, no configuration files, no runtime bloat. Run directly in any repository root using `npx`:

```bash
# 🚀 Instant scan (zero local install required):
npx authwarden-cli scan .

# 👁️ Continuous Watch Mode (instant re-scan on file save):
npx authwarden-cli scan . --watch

# 📈 Generate beautiful standalone interactive HTML dashboard:
npx authwarden-cli scan . --format html --output report.html

# 📌 Baseline snapshots (suppress legacy findings, only block newly introduced issues):
npx authwarden-cli scan . --save-baseline .authwarden-baseline.json
npx authwarden-cli scan . --baseline .authwarden-baseline.json

# 🗺️ Route inventory: every endpoint found and how it is protected
npx authwarden-cli routes .

# 📦 Look up dependency versions on OSV.dev (opt-in; sends package names and versions only):
npx authwarden-cli scan . --online

# 🔍 Safe read-only active live validation for discovered secrets (Stripe, GitHub, OpenAI, Anthropic, Slack):
npx authwarden-cli scan . --verify

# 📊 Export SARIF for GitHub Code Scanning / Security Tab:
npx authwarden-cli scan . --format sarif --output results.sarif

# 🛑 Fail CI builds only on High and Critical findings:
npx authwarden-cli scan . --fail-on high
```

### Global Installation (Optional)

```bash
npm install -g authwarden-cli

# Then run anywhere:
authwarden scan .
```

---

## 🎯 Why AuthWarden?

General-purpose SAST tools are good at injection bugs: there is a dangerous call to match. Missing authorization is harder to see, because the bug is a check that is *not* there. Yet Broken Object Level Authorization is risk #1 in the [OWASP API Security Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), and a route that forgot its auth middleware rarely shows up in a SAST report.

**AuthWarden** focuses on that gap:

1. **Focus on Access Control & Logic:** Understands routing in Next.js (App Router, Pages Router and Server Actions), Express, Fastify, FastAPI, Flask, Django / Django REST Framework, Java Spring Boot, and C# / ASP.NET Core (controllers and Minimal APIs). Flags unauthenticated mutating endpoints and database queries lacking tenant ownership filters (`BOLA / IDOR`).
2. **Secret Detection with Active Verification:** Provider-specific patterns plus Shannon entropy for generic tokens. Secrets are redacted in every output format (`sk_live_***`), and `--verify` performs read-only live checks against GitHub, Stripe, OpenAI, Anthropic and Slack.
3. **Import-Aware Dependency Scanner:** Flags known-vulnerable dependencies and tells you whether the package is actually **imported** somewhere in your source (an import-level check, not call-graph analysis). Works offline from a snapshot of OSV.dev advisories for 31 widely used packages; add `--online` to query the full [OSV.dev](https://osv.dev) database.
4. **AI Agent & Model Context Protocol (MCP) Guard:** Modern AI developer workflows rely on MCP servers (`mcp.json`) and LLM tools. AuthWarden audits tool declarations for unsandboxed shell execution and root filesystem mounts.
5. **Coverage Transparency (No False Pass):** AuthWarden reports which languages it covers fully and which only partly, so a clean result on a stack it barely understands is not mistaken for a pass.
6. **Fast & Zero Dependencies:** Pure JavaScript with no `npm` dependencies. Scanning this repository (about 50 files) takes roughly 30 ms on a laptop; expect time to grow linearly with file count.
7. **Route Inventory with Upstream Auth Awareness:** `authwarden routes` lists every discovered endpoint with its protection status and the evidence for it. Guards declared one level up are understood: Express `router.use(auth)`, Next.js `middleware.ts` matchers, FastAPI router `dependencies`, Django `include()` prefixes and DRF `DEFAULT_PERMISSION_CLASSES`, ASP.NET Core fallback policies and Spring `SecurityFilterChain`.

---

## ✨ Key Capabilities

### 1. 🛡️ Broken Object Level Authorization (BOLA / IDOR)
Identifies when an API endpoint handles resource IDs from client input (`req.params.id`) but performs database queries without scoping to the authenticated user's organization or tenant.

```typescript
// ❌ VULNERABLE (Flagged by AUTH-003: Unscoped Object Query)
export async function getInvoice(req, res) {
  const invoice = await db.invoice.findById(req.params.id);
  return res.json(invoice);
}

// ✅ REMEDIATED
export async function getInvoice(req, res) {
  const invoice = await db.invoice.findFirst({
    where: { id: req.params.id, orgId: req.user.orgId }
  });
  return res.json(invoice);
}
```

### 2. ⚡ Next.js App Router & Server Actions Auditing
Server Actions (`'use server'`) are publicly exposed HTTP POST endpoints. AuthWarden flags mutations executed without identity or session assertions.

```typescript
// ❌ VULNERABLE (Flagged by AUTH-004: Server Action Missing Identity Check)
'use server';
export async function deleteUserRecord(userId: string) {
  await db.users.delete({ where: { id: userId } });
}

// ✅ REMEDIATED
'use server';
export async function deleteUserRecord(userId: string) {
  const session = await auth();
  if (!session?.user?.isAdmin) throw new Error('Unauthorized');
  await db.users.delete({ where: { id: userId } });
}
```

### 3. ⚖️ Business Logic & Workflow State Guard
Catches multi-step transaction evasions, client-supplied payment status manipulation, and non-atomic Time-of-Check to Time-of-Use (TOCTOU) race conditions:

```typescript
// ❌ VULNERABLE (Flagged by LOGIC-001: Client-Supplied Payment Status)
app.post('/api/checkout/complete', async (req, res) => {
  if (req.body.is_paid) {
    await fulfillOrder(req.body.orderId);
  }
});

// ❌ VULNERABLE (Flagged by LOGIC-002: TOCTOU Double-Spend Race Condition)
if (user.balance >= amount) {
  await sleep(100); // Async gap allows parallel requests to spend balance twice
  user.balance -= amount;
  await user.save();
}
```

### 4. 🔑 Precision Secret Scanner with Auto-Redaction
Detects credentials for AWS, GitHub, Stripe, OpenAI, Anthropic, Slack, GCP, database connection URIs, private keys (PEM and PGP) and generic high-entropy tokens. Every secret snippet is automatically redacted (`sk_live_51M***...***`) to prevent leakage into CI build logs. A secret is also masked wherever another finding quotes the same line (a SAST snippet or a taint data flow).

Every text file is scanned, including `.github/` workflows and `.vscode/` settings (where VS Code keeps `mcp.json`). Only `.git` itself, dependency and build output folders (`node_modules`, `dist`, `build`, `vendor` and similar) and binary files are skipped.

```bash
# Safe read-only active verification against live provider APIs:
npx authwarden-cli scan . --verify
```

### 5. 📋 OpenAPI & Swagger Security Auditor
Audits `openapi.yaml`, `swagger.json`, and Postman collections for:
- Sensitive operations missing `security:` authentication schemes.
- Explicit public overrides (`security: []`) on administrative routes.
- API keys, tokens, or credentials passed via URL query parameters (`in: query`).
- Insecure cleartext transport (`http://`) in production server URLs.

### 6. 📦 SCA & Known CVE Scanner with Reachability Analysis
Audits `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `go.mod`, `composer.json`, `.csproj`, `packages.lock.json`, and `pom.xml` for known CVEs across modern ecosystems (npm, PyPI, Go, Composer, NuGet, and Maven). An import-level reachability check marks which vulnerable packages are actually imported in your source.

By default this uses an offline snapshot (`src/data/cve-db.json`): every OSV.dev advisory for 31 widely used packages, with the real affected version ranges, so a version is only reported when it falls inside a vulnerable range. The snapshot is regenerated with `npm run update-cve-db`. A package outside those 31 is not covered offline. Pass `--online` to look up every pinned dependency version in the [OSV.dev](https://osv.dev) database. Online mode sends only the ecosystem, package name and version of each dependency, never file paths or source code. If the lookup fails, the scan continues with the offline list and says so.

### 7. 🤖 AI Agent & MCP Config Guard
Audits Claude Desktop, Cursor, and custom AI agent tool manifests (`mcp.json`) for unsandboxed shell execution (`bash`, `powershell`), root filesystem access (`/`) and hardcoded secrets. Also flags tool poisoning: hidden, model-directed instructions inside MCP tool descriptions (`MCP-005`).

### 8. 🐳 Infrastructure as Code (IaC) Doctor
Audits `Dockerfile`, `docker-compose.yml`, `*.tf`, and Kubernetes manifests for root execution, sensitive port exposure (`3306`, `5432`, `6379`), and `/var/run/docker.sock` escapes. This is a small set of high-signal checks, not a replacement for a dedicated IaC scanner such as Trivy or Checkov.

### 9. 🗺️ Route Inventory
`authwarden routes .` prints every endpoint AuthWarden discovered (Next.js, Express, Fastify, FastAPI, Flask, Django, ASP.NET Core, Spring), whether auth was detected, and why:

```text
  UNPROTECTED POST   /billing/export
              src/app.js:14 · Express · no auth middleware found
  PROTECTED   DELETE /admin/users/:id
              src/admin.js:9 · Express · router.use(auth) at line 3
```

Use `--format json` to feed the inventory into a review checklist. Each route has one of three states:

- `protected`: an auth identifier was found in the route's middleware, handler, or an upstream guard.
- `unprotected`: no auth was detected. Intentionally public endpoints (login, health checks) appear here too.
- `unknown`: middleware is present but not recognised as auth, for example a project-specific `security.appendUserId()`, or a wrapper, a helper or the handler checks the caller but not provably on every path (`if (!session && settings.private)`). List such names under `authIdentifiers` in `.authwardenrc.json` and they count as auth.

A Next.js route whose only check is in `proxy.ts` / `middleware.ts` is `protected` with `"proxyOnly": true`, and the terminal shows it as `PROXY ONLY`. Next.js does not treat Proxy as an authorization boundary, so a request that gets past it reaches the handler unchecked: verify the session in the handler too. The summary counts these routes under `proxyOnly`.

---

## 📊 Comparison with Existing Tools

| Capability | SonarQube | Semgrep CE | TruffleHog | **AuthWarden** |
|:---|:---:|:---:|:---:|:---:|
| **Zero Dependencies / No Setup** | ❌ (JVM required) | ⚠️ (Python/Docker) | ✅ (Go binary) | **✅ Node.js only** |
| **BOLA / IDOR Heuristic** | — | ⚠️ (custom rules) | — | **✅ Built-in** |
| **Next.js Server Actions Check** | — | ⚠️ (custom rules) | — | **✅ Built-in** |
| **Business Logic State Guard** | — | ⚠️ (custom rules) | — | **✅ Built-in** |
| **OpenAPI Spec Audit** | — | ⚠️ (custom rules) | — | **✅ Built-in** |
| **Route Inventory with Auth Status** | — | — | — | **✅ Built-in** |
| **SCA with Import-Level Reachability** | ⚠️ (paid SCA add-on) | ⚠️ (Semgrep Supply Chain, paid) | — | **⚠️ Import check only** |
| **Syntax-Aware Matching / Cross-Function Taint** | ✅ | ✅ syntax-aware; cross-file taint in Pro | — | **❌ Pattern-based** |
| **Live Secret Active Verification**| — | ⚠️ (Semgrep Secrets, paid) | ✅ | **✅ Built-in (Read-only)** |
| **AI Agent / MCP Tool Audit** | — | — | — | **✅ Built-in** |
| **Output Formats** | Proprietary | SARIF/JSON | JSON | **TUI / HTML / SARIF / PR Markdown / JSON** |

`—` means we found no documented built-in feature for it, not that the tool cannot be extended to do it; Semgrep in particular can express many of these checks as custom rules. The other tools' columns reflect our reading of their public documentation and may be out of date; corrections are welcome.

AuthWarden is narrow on purpose. For deep SAST use Semgrep or Opengrep, for broad secret coverage use Gitleaks or TruffleHog, and for IaC use Trivy or Checkov; AuthWarden is meant to sit next to them and cover authorization.

---

<a id="cicd"></a>
## 🛠️ CI/CD Pipelines & Pre-commit Quality Gates

AuthWarden is engineered from the ground up for seamless, zero-friction CI/CD pipeline integration. With zero dependencies and fast execution, it runs natively on every push or pull request without slowing down your engineering velocity.

### 1. ⚡ GitHub Actions (Native Code Scanning & SARIF)

Upload vulnerability findings directly to GitHub's native **Security tab (Code Scanning alerts)** with automated line-level PR annotations:

Create `.github/workflows/security.yml`:

```yaml
name: AuthWarden Security Scan
on:
  push:
    branches: [main]
  pull_request:

jobs:
  authwarden:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      contents: read
    steps:
      - uses: actions/checkout@v5

      - name: Run AuthWarden
        uses: manhnv-vnext/authwarden@v1
        with:
          format: sarif
          output: results.sarif
          fail-on: high
          # For pull requests from forks: ignore the repository's own config,
          # custom rules, inline suppressions and .gitignore
          untrusted: ${{ github.event.pull_request.head.repo.fork == true }}

      - name: Upload SARIF to the Security tab
        uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: results.sarif
```

Action inputs: `path`, `format` (`terminal`, `sarif`, `markdown`, `json`), `output`, `fail-on`, `untrusted`, `online`, `verify`, `staged`. A Markdown summary of the findings is always added to the job summary.

### 2. 🦊 GitLab CI/CD Pipeline

Add AuthWarden as a security gate in your `.gitlab-ci.yml`:

```yaml
stages:
  - test
  - security

authwarden_scan:
  stage: security
  image: node:20-alpine
  script:
    - npx authwarden-cli scan . --fail-on high
  allow_failure: false
```

### 3. 🪝 Instant Pre-commit Git Hook (1 Second)

Block broken authorization routes and exposed secrets from ever reaching remote branches:

```bash
npx authwarden-cli init-hook
```

Using the [pre-commit](https://pre-commit.com) framework instead? Add this to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/manhnv-vnext/authwarden
    rev: v1.14.1
    hooks:
      - id: authwarden
```

Either way, the hook runs the published npm package with `--staged --fail-on high`. `init-hook` creates an executable `pre-commit` hook in the directory git runs hooks from: `.git/hooks`, the directory named by `core.hooksPath` if you set one, or the main repository's hooks when run from a linked worktree. The hook scans the staged content before each commit. An existing hook is never overwritten; the command prints the line to add instead.

### 4. 🛑 CI Quality Gate Flags

Fine-tune your build pipeline failure thresholds:
- `--fail-on critical`: Exit code `1` only if Critical findings (active secrets, RCE, severe IDOR) are found.
- `--fail-on high` (Default): Exit code `1` on High or Critical findings.
- `--fail-on medium`: Strict compliance mode for zero warnings.
- `--format html`: Generates an interactive, zero-dependency offline security dashboard with KPIs, search, and remediation copy.
- `--format sarif`: Generates standard OASIS SARIF v2.1.0 output for GitHub/GitLab Code Quality tabs.
- `--format json`: Machine-readable JSON output for custom security dashboards.
- `--format markdown`: Clean markdown table suitable for posting directly as a Pull Request comment or automatically uploaded via `$GITHUB_STEP_SUMMARY`.
- `--baseline <file>`: Suppress historical known vulnerabilities so CI only blocks newly added issues. A finding matches a baseline entry by rule, file and code snippet (not line number, so moving code does not break the match). Each entry absorbs one finding, so a new copy of a baselined line is still reported.
- `--save-baseline <file>`: Create a baseline snapshot file from the current scan findings.
- `--watch`: Real-time developer watch mode that re-scans files instantaneously upon save.
- `--show-all`: List every finding in the terminal, also when there are many `AUTH-003` with `LOW` confidence.
- `--untrusted`: Treat the scanned repository as input only (see [Scanning Code You Do Not Trust](#-scanning-code-you-do-not-trust)).
- `--staged`: Scan a snapshot of the git index, that is, the content that would be committed, restricted to staged files.
- `--online`: Query OSV.dev for every pinned dependency version (sends package names and versions only).
- `--config <file>`: Load configuration options from a custom config file (or defaults to `.authwardenrc.json`).

### 5. ⚙️ Configuration File (`.authwardenrc.json`)

You can create an optional `.authwardenrc.json` in your repository root to configure defaults:

```json
{
  "failOn": "high",
  "format": "terminal",
  "verify": false,
  "ignoreRules": ["SAST-009"],
  "ignorePaths": ["legacy/**", "fixtures/**"],
  "allowSecrets": ["^sk_test_", "EXAMPLE_KEY"],
  "authIdentifiers": ["appendUserId", "isAccounting"],
  "online": false,
  "baseline": ".authwarden-baseline.json"
}
```

`ignorePaths` matches whole path segments: `"test"` skips `test/` and `src/test/` but not `src/latest/`; `"legacy/**"` skips everything under `legacy/` at the repository root; `"*.spec.ts"` matches by suffix. `allowSecrets` takes regular expressions; a secret whose value or source line matches one is not reported. `authIdentifiers` lists the names of your own auth middleware or dependencies. A `baseline` path is relative to the config file. `output`, `watch`, `verify` and `online` are only honoured from a file passed with `--config`, not from one discovered in the scanned directory.

### 6. 🎚️ Confidence Levels

Every finding carries a `confidence` (`HIGH`, `MEDIUM`, `LOW`) and a CWE id, shown in the terminal, JSON and SARIF (`precision`) output. `HIGH` means an exact pattern or configuration value; `LOW` means a naming or proximity heuristic that needs review. Run `authwarden rules` to see the level for each rule.

`AUTH-003` (BOLA / IDOR) with `LOW` confidence is a list to review, and most entries turn out fine: the owner check is often somewhere a static scan cannot see. When there are more than three, the terminal shows one line with their number instead of each finding. `--show-all` lists them. They still count in the summary and for `--fail-on`, and JSON, SARIF, Markdown and HTML reports always contain every finding.

---

## 🧪 How Accurate Is It?

AuthWarden matches patterns; it does not parse or type-check your code. Treat its output as leads for review, not as proof either way.

**On real vulnerable apps.** [docs/case-studies.md](https://github.com/manhnv-vnext/authwarden/blob/main/docs/case-studies.md) runs AuthWarden on OWASP Juice Shop, OWASP crAPI and VAmPI and compares the results with each project's documented vulnerabilities: what it catches (SQL injection in login and search, basket and mechanic-report BOLA, SSRF, a hard-coded JWT key), what it misses (Python/Java taint, spec-first Connexion routing) and where it is noisy.

**Regression corpus.** The repository ships a labelled corpus (`test/benchmark/corpus.mjs`): 93 small cases, each marked vulnerable or safe for one rule.

```bash
npm run bench
```

The current result is 47 of 47 vulnerable cases detected and 1 false positive in 46 safe cases (an object lookup on public data, which cannot be told apart statically). The cases are written by the maintainers and the scanner is tuned against them, so read the numbers as a regression guard, not as real-world precision or recall. `npm test` fails if any case changes outcome.

**Real projects.** Each release is also run against eight public projects (OWASP NodeGoat and Juice Shop, the FastAPI full-stack template, Spring PetClinic, Express, Vercel Commerce, dotnet/eShop, and the RealWorld Express app). What that shows today:

- Route inventory: on NodeGoat (20 routes) and the FastAPI template (23 routes) every route's protected / public status matched a manual read of the source. On Juice Shop 42 of 253 routes come out as `unknown`, because its own middleware names (`security.appendUserId()`) are not recognisable without `authIdentifiers`.
- Findings: in our own triage of these projects, roughly half of the non-dependency findings needed no action. Typical noise is server actions that are public by design (a shopping cart) and object lookups on public data.
- Flask: `@app.route` / `@bp.route` with `methods=[...]`, `@app.get`-style decorators, blueprints declared in another module, `url_prefix` on the `Blueprint(...)` and a rejecting `before_request` hook are understood. A prefix given only at `register_blueprint(..., url_prefix=...)` is not applied. Checked against miguelgrinberg/microblog: all 35 routes and their labels match the source.
- Next.js Pages Router (`pages/api/**`): the default-exported handler, auth wrappers such as `withApiAuthRequired`, `req.method` branches, and branches that hand off to a function imported from another file are understood. `next-connect` method chains are reported as a single `ANY` route. A login handler that calls `authenticate(...)` is labelled `protected`.
- Auth helpers: a check made in a function the handler calls (`await currentUserId()`) counts when that function throws or redirects without a session, or when the handler rejects its empty result. The helper may be in the same file or reached through relative ES imports (named, default or `import * as user`), `@/` or `~/` aliases, `#` aliases from `imports` in the nearest `package.json` (plain `./` targets, not conditional ones), barrel files and `cache()`, up to three calls away. Helpers from `require()` or from a package are not followed: list them in `authIdentifiers`.
- Handler wrappers: for `export const POST = withTeam(async (req) => { ... })` and `client.action(async () => { ... })`, the body of `withTeam` or the client's `.use()` middleware is read, in Next.js Route Handlers, Pages Router default exports and Server Actions. A wrapper that rejects before it runs the handler makes the route `protected`; one that may let some requests through unchecked makes it `unknown`. In the Pages Router, handlers that the default export dispatches to per method (`if (req.method === 'GET') return getHandler(req, res)`) are followed as well.
- Django: `urlpatterns` with `path()` / `re_path()` and `include()` prefixes, `@login_required` / `@permission_required` function views, `LoginRequiredMixin` / `PermissionRequiredMixin` class-based views (in an order where their dispatch runs), DRF `permission_classes` including `DEFAULT_PERMISSION_CLASSES` in settings, and `LoginRequiredMiddleware` are understood. DRF router routes (`include(router.urls)`) and anything that cannot be resolved are reported as `unknown`, never `protected`.
- Not covered at all: Go, Ruby and PHP routing. Those projects get secret, dependency, IaC and line-pattern checks only.

**How a route is judged.** A route is `protected` only when all of these hold:

- An auth identifier is found in real code. Comments and the contents of strings are removed first, so a word in a path, a string or a comment never counts.
- The check enforces something:
  - In a handler body, an `if` must test that the caller is **not** allowed (`!session`, `user == null`, `role !== 'admin'`) and turn the request away, or a call such as `requireUser()` must reject on its own and not have its error swallowed by a `try/catch`. Within a Pages Router handler, a check counts only for the method branch it sits in. These do not count:
    - reading `req.user` for a log line;
    - an unchecked `getSession()`;
    - a lookup of some other record (`getUser(params.id)`, `getUser(email)`);
    - a positive branch such as `if (session) { personalise }`, which lets anonymous callers through;
    - checking only that a token is present, then decoding it without verifying;
    - an auth SDK's admin API;
    - a rejection that has nothing to do with the caller.
  - Middleware written inline is judged by what it does, not by the words it contains.
  - In JavaScript and TypeScript handlers the check must run before the first database write that every request reaches.
  - Optional auth does not count: `auth.optional`, `{ auth: false }`, `auth({ authRequired: false })`, `.unless({ path })` for the listed paths, `Depends(get_current_user_optional)`, `HTTPBearer(auto_error=False)`, `@jwt_required(optional=True)`, `@PreAuthorize("permitAll()")`.
- The guard is shown to apply to this route:
  - Next.js middleware:
    - its `matcher`; entries with `has`/`missing` make the result `unknown`;
    - which paths its own conditions protect and which they let through, including Clerk's `isPublicRoute`;
    - where the file sits.
  - Express and Fastify: the receiver, the `app.use` prefix, and the block the guard is declared in.
  - Spring: each `SecurityFilterChain` in `@Order`, with its `securityMatcher` and its rules in order, per module. Test configuration is ignored.
  - Django: the `include()` prefix chain that reaches the view, decorator and mixin order (a mixin behind the view class never runs), and for DRF the class `permission_classes` over the settings default; a custom permission class or missing settings make the route `unknown`.
  - ASP.NET: `[AllowAnonymous]` at any level, base classes in the same project, the minimal-API group chain, and extension methods that are guarded at every call site.

When a guard exists but whether it applies cannot be decided, the route is `unknown`, never `protected`. Findings on `unknown` routes carry `confidence: LOW`.

This labelling has been through four adversarial reviews. Each was done by a separate AI review agent that had not written the code, and that tested these rules with fixtures it wrote itself:

| Release reviewed | Cases written | Reported `protected` without real auth | Wrongly reported unprotected | Missing from the inventory | Super-linear inputs |
|---|---:|---:|---:|---:|---:|
| v1.9.x → fixed in v1.10.0 | 42 failing | 35 | 7 | — | — |
| v1.10.0 → fixed in v1.11.0 | 43 failing | 37 | 3 | — | 3 |
| v1.11.1 → fixed in v1.12.0 | 42 failing | 29 | 2 | 5 | 6 |
| v1.12.0 → fixed in v1.13.0 | 40 written, 21 right | **8 of 21** | 8 of 19 | 3 | 0 |

Every failing case is a regression test (`test/labelReview*.test.js`).

**How to read this.** The first three rounds kept only failing cases, and the false-`protected` count did not fall (35, 37, 29). So v1.12.0 changed the rules instead of adding exceptions:
- Checks are tied to control flow: they need the right polarity and must stop the handler.
- Checks are tied to the branch and HTTP method they sit in.

The fifth round was run as a measurement. It used the same method (idioms from library documentation, written in one pass), and recorded every case. Routes wrongly reported `protected` fell to 8 of the 21 cases that should not be. Two costs showed up:
- The stricter polarity rule rejected some official "if signed in, return; otherwise 401" examples. v1.13.0 recognises that shape again.
- What still defeats the rules:
  - errors swallowed by promise chains;
  - rejections that don't stop the handler;
  - middleware trusted for its name. Since v1.13.0, middleware declared in the same file is judged by its body.

`protected` is a much better signal than it was, but still a hint, not a guarantee. When a route matters, read it.

---

## 🔒 Scanning Code You Do Not Trust

By default AuthWarden behaves like most linters: the repository can tune it through `.authwardenrc.json`, `rules/*.json`, `.gitignore` and inline `authwarden-ignore` comments. That is right for your own code and wrong for a pull request from a fork, where the author controls all of those files.

```bash
npx authwarden-cli scan . --untrusted
```

`--untrusted` (or `AUTHWARDEN_UNTRUSTED=true`) ignores the repository's config file, custom rules, inline suppressions and `.gitignore`. Pass your own settings with `--config /path/outside/the/repo.json`.

Protections that are always on:

- A config file found inside the scanned directory can never set `output`, `watch`, `verify` or `online`; those are accepted only on the command line or through `--config`.
- Custom rules run in a worker thread with a time limit, so a catastrophic regex cannot hang the scan. Rule ids and severities are validated.
- Symbolic links are not followed.
- Suppressions are reported: the summary states how many findings were hidden by configuration and by inline comments, and an inline marker only works inside a comment.
- Report text taken from scanned files is escaped in the HTML and Markdown reports.
- Every secret on a reported line is masked, private key bodies are never printed, and connection strings keep the host but not the password.

---

## 📜 Rule Catalog

AuthWarden ships with 68 rules across 10 categories (run `authwarden rules` for severity, confidence and CWE of each):

| Category | Rule ID | Title | Default Severity |
|:---|:---|:---|:---:|
| **API & Auth** | `AUTH-001` | Shadow Admin Route Missing Auth Middleware | `CRITICAL` |
| **API & Auth** | `AUTH-002` | State-Modifying Route Without Authentication | `HIGH` |
| **API & Auth** | `AUTH-003` | Potential BOLA / IDOR Unscoped Object Query | `HIGH` |
| **API & Auth** | `AUTH-004` | Server Action Missing Identity Check | `HIGH` |
| **API & Auth** | `AUTH-005` | Mass Assignment in Request Body Handling | `MEDIUM` |
| **API & Auth** | `AUTH-006` | Unthrottled Auth Endpoint (Brute-Force Risk) | `HIGH` |
| **API & Auth** | `AUTH-007` | Sensitive Data Exposure (Password Hash in Response) | `HIGH` |
| **API & Auth** | `AUTH-008` | Unauthenticated File Upload Endpoint (DoS / Malware Staging) | `HIGH` |
| **API & Auth** | `AUTH-009` | Insecure CORS Policy (Arbitrary / Wildcard Origin with Credentials) | `HIGH` |
| **Business Logic**| `LOGIC-001` | Multi-Step Workflow / Payment Status Evasion via Client Payload | `HIGH` |
| **Business Logic**| `LOGIC-002` | Potential TOCTOU Race Condition on Balance / Coupon State | `HIGH` |
| **Business Logic**| `LOGIC-003` | Unchecked Numeric Input: Negative Price / Quantity Tampering | `HIGH` |
| **Business Logic**| `LOGIC-004` | Insecure JWT Verification: Missing Algorithm Whitelist | `MEDIUM` |
| **Business Logic**| `LOGIC-005` | Client-Only Logout: Missing Server-Side Session Revocation | `MEDIUM` |
| **Business Logic**| `LOGIC-006` | Disabled JWT Signature or Expiration Validation in Token Config | `CRITICAL` |
| **API Contract** | `SPEC-001` | Unprotected Sensitive Operation in API Specification | `HIGH` |
| **API Contract** | `SPEC-002` | Explicit Public Security Override (`security: []`) | `HIGH` |
| **API Contract** | `SPEC-003` | Sensitive Credential Defined as URL Query Parameter | `HIGH` |
| **API Contract** | `SPEC-004` | Insecure Cleartext Transport (HTTP) in Server URL | `MEDIUM` |
| **API Contract** | `SPEC-005` | Unconditional Swagger UI Registration in Production | `MEDIUM` |
| **SAST & Taint** | `TAINT-001` | Taint Flow: Request Input Reaches Command Execution (RCE) | `CRITICAL` |
| **SAST & Taint** | `TAINT-002` | Taint Flow: Request Input Reaches Raw SQL Query | `CRITICAL` |
| **SAST & Taint** | `TAINT-003` | Taint Flow: Request Input Reaches File System Read | `HIGH` |
| **SAST & Taint** | `TAINT-004` | Taint Flow: Request Input Reaches Outbound HTTP Call (SSRF) | `HIGH` |
| **SAST & Taint** | `SAST-001` | SQL Injection: Dynamic Query Construction with User Input | `CRITICAL` |
| **SAST & Taint** | `SAST-002` | Command Injection: Untrusted Input in System Shell Call | `CRITICAL` |
| **SAST & Taint** | `SAST-003` | Dangerous Dynamic Code Execution via `eval()` | `CRITICAL` |
| **SAST & Taint** | `SAST-004` | Server-Side Request Forgery (SSRF) | `HIGH` |
| **SAST & Taint** | `SAST-005` | Path Traversal: Arbitrary File Read / Include | `HIGH` |
| **SAST & Taint** | `SAST-006` | Cross-Site Scripting (XSS): `dangerouslySetInnerHTML` / DOM | `HIGH` |
| **SAST & Taint** | `SAST-007` | Insecure Deserialization (`pickle` / unsafe `yaml`) | `CRITICAL` |
| **SAST & Taint** | `SAST-008` | Disabled TLS Certificate Verification | `HIGH` |
| **SAST & Taint** | `SAST-009` | Weak Cryptographic Hash (MD5 / SHA-1) | `MEDIUM` |
| **SAST & Taint** | `SAST-011` | Open Redirect: Unvalidated URL in Redirect Call | `MEDIUM` |
| **SAST & Taint** | `SAST-012` | Arbitrary File Upload: Unsanitized File Name in Path (CWE-434) | `HIGH` |
| **Secrets** | `SEC-001` | AWS Access Key ID Exposure | `CRITICAL` |
| **Secrets** | `SEC-002` | GitHub Personal Access Token Exposure | `CRITICAL` |
| **Secrets** | `SEC-003` | OpenAI API Secret Key Exposure | `CRITICAL` |
| **Secrets** | `SEC-004` | Stripe Live Secret Key Exposure | `CRITICAL` |
| **Secrets** | `SEC-005` | Slack Bot / Webhook Token Exposure | `HIGH` |
| **Secrets** | `SEC-006` | Google Cloud API Key Exposure | `HIGH` |
| **Secrets** | `SEC-007` | Database Connection URI with Plaintext Password | `CRITICAL` |
| **Secrets** | `SEC-008` | Private Cryptographic Key in Source | `CRITICAL` |
| **Secrets** | `SEC-009` | Anthropic API Key Exposure | `CRITICAL` |
| **Secrets** | `SEC-010` | Generic High-Entropy Secret / Token Exposure | `HIGH` |
| **Secrets** | `SEC-011` | Hardcoded Application Secret (Session / JWT Signing Key) | `HIGH` |
| **IaC & Cloud** | `IAC-001` | Container Default Execution as Root | `MEDIUM` |
| **IaC & Cloud** | `IAC-002` | Insecure Remote Script Pipe (`curl \| sh`) | `HIGH` |
| **IaC & Cloud** | `IAC-003` | Exposed Database Port in Container Manifest | `HIGH` |
| **IaC & Cloud** | `IAC-004` | Docker Daemon Socket Mounted in Container | `CRITICAL` |
| **IaC & Cloud** | `IAC-005` | Privileged Container Mode in Docker Compose | `HIGH` |
| **IaC & Cloud** | `IAC-006` | Public S3 Bucket Configuration in Terraform | `CRITICAL` |
| **IaC & Cloud** | `IAC-007` | Sensitive Port Open to `0.0.0.0/0` in Security Group | `CRITICAL` |
| **IaC & Cloud** | `IAC-008` | Kubernetes Pod Configured with Host Network or Host PID | `HIGH` |
| **IaC & Cloud** | `IAC-009` | Kubernetes Container Allows Privilege Escalation | `HIGH` |
| **IaC & Cloud** | `IAC-010` | Secret Baked into Dockerfile `ENV` Instruction | `CRITICAL` |
| **IaC & Cloud** | `IAC-011` | Unencrypted Storage Volume / Database in Terraform | `MEDIUM` |
| **AI & MCP** | `MCP-001` | Unsandboxed Shell Execution Tool in MCP Config | `CRITICAL` |
| **AI & MCP** | `MCP-002` | Unrestricted Root Filesystem Path in MCP Server | `HIGH` |
| **AI & MCP** | `MCP-003` | Hardcoded Secret in MCP Server Config | `CRITICAL` |
| **AI & MCP** | `MCP-004` | Prompt Injection Risk in Agent System Prompt | `MEDIUM` |
| **AI & MCP** | `MCP-005` | Hidden Instruction in MCP Tool Description (Tool Poisoning) | `HIGH` |
| **SCA & CVE** | `CVE-xxxx` | Known Vulnerable Dependency (npm, PyPI, Go, Composer, NuGet, Maven) | `HIGH` / `CRITICAL` |
| **SCA & CVE** | Reachability | Import-level tag: is the vulnerable package imported in source? | `INFO` |
| **Supply Chain** | `SUPPLY-001`| Suspicious Outbound Script in Package Lifecycle Hook | `CRITICAL` |
| **Supply Chain** | `SUPPLY-002`| Unpinned Git Repository Dependency | `HIGH` |
| **App Config** | `CONF-001` | Disabled Database TLS Certificate Validation (`TrustServerCertificate=True`) | `HIGH` |
| **App Config** | `CONF-002` | DetailedErrors Enabled in Application Configuration | `MEDIUM` |
| **App Config** | `CONF-003` | CustomErrors Mode Set to Off in `Web.config` | `MEDIUM` |
| **Mobile Security** | `MOBILE-001`| Insecure Cleartext HTTP Traffic Allowed (Android / iOS ATS) | `HIGH` |
| **Mobile Security** | `MOBILE-002`| Broad External Storage Permission Requested in AndroidManifest | `MEDIUM` |

---

## 🤝 Contributing

We welcome community contributions, rule submissions, and framework integrations!
1. Check existing issues or submit a rule proposal using our [Rule Request Template](.github/ISSUE_TEMPLATE/rule_request.md).
2. Read [CONTRIBUTING.md](CONTRIBUTING.md) for local development setup and testing guidelines.
3. Submit a Pull Request following our [PR Template](.github/PULL_REQUEST_TEMPLATE.md).

---

## 📄 License

AuthWarden is open-source software licensed under the [Apache 2.0 License](LICENSE).
