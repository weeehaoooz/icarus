# CLAUDE.md — Icarus

Icarus is an IAM/RBAC platform: three Go microservices (auth, admin/governance, access-request workflow) and an Angular admin console. It is meant to become the shared IAM for Nomos and Atlas Workspace. Planning, research and decisions live in the parent workspace hub `../projects/icarus.md`; keep this file about the code.

## Layout

```
backend/icarus-auth-ms/      :8080  module icarus-auth-ms      cmd/auth-server/main.go
backend/icarus-admin-ms/     :8081  module icarus-admin-ms     cmd/admin-server/main.go
backend/icarus-workflow-ms/  :8082  module icarus-workflow-ms  cmd/workflow-server/main.go
frontend/icarus-frontend/    :4201  Angular 22 (angular.json project name "crm", package name "iam")
helm/icarus/                 chart: 4 Deployments + Services, 3 HPAs (backend only), nginx Ingress
DEPLOYMENT.md                startup order, secrets, HA notes (short, partly aspirational)
.agents/rules/               agent rules (frontend-testing.md: default to manual testing)
```

Each Go service is its own module (Go 1.26.3, stdlib `net/http` ServeMux with method+path patterns, `golang-jwt/jwt/v5`, `modernc.org/sqlite` (pure Go, CGO off)). There is no shared Go package: `crypto/verifier.go`, `securitylog/` and `CustomClaims` are **copy-pasted** across services. Change all copies together.

Per-service package layout: `cmd/<name>-server/main.go` (env loading, wiring) and `internal/{crypto,handler,models,repository,securitylog}`. auth-ms also has `internal/ldap`, `internal/ratelimit` and black-box tests in `tests/`.

- **Routes** are registered in one place per service: `internal/handler/handler.go` `RegisterRoutes`. Handlers are methods on `HandlerServer`. Auth is applied per route by wrapping (`UserRequired`/`AdminRequired` in auth-ms, `AdminRequired` in admin-ms, `AuthRequired`/`AdminRequired` in workflow-ms). Unwrapped routes are fully public.
- **Storage**: `internal/repository` holds one `SQLRepository` with raw SQL. auth-ms supports `sqlite` and `postgres` (every query is written twice, `?` vs `$n`, branched on `r.driver`); admin-ms and workflow-ms are SQLite only.
- **Migrations** live in `internal/repository/migrations/` (embedded with `//go:embed migrations`) and run on startup. Only auth-ms on **Postgres** uses golang-migrate (`migrations/postgres`, up and down). **All SQLite paths**, auth-ms included, use a hand-rolled runner: a `schema_migrations` table, `.up.sql` files only, and statements split on `;`, so don't put `;` inside strings or triggers. The auth-ms `sqlite/*.down.sql` files are never run. To add a migration, create the next `00000N_name.up.sql`. For auth-ms, add it under both `sqlite/` and `postgres/`, plus a `.down.sql`.
- **Responses**: `respondWithJSON` / `respondWithError` (`{"error": "..."}`). Security events go through `SecLogger.LogEvent(...)` (slog JSON to stdout, plus `SECURITY_LOG_FILE` if set). Follow both patterns in new handlers.

## Config

Each service calls `godotenv.Load("env/.env")` relative to the **working directory**, so run it from its service dir. Then it reads env vars with hardcoded defaults:

| Service | Vars (default) |
|---|---|
| auth | `PORT` (8080), `KEYS_DIR` (`./keys`), `DATABASE_DRIVER` (`sqlite`/`postgres`), `DATABASE_PATH` (`./auth.db`), `DATABASE_URL` (required for postgres), `SECURITY_LOG_FILE` |
| admin | `PORT` (8081), `DATABASE_PATH` (`./platform.db`), `AUTH_MS_CERTS_URL`, `AUTH_MS_URL` (else derived by cutting `AUTH_MS_CERTS_URL` at `/certs`) |
| workflow | `PORT` (8082), `DATABASE_PATH` (`./workflow.db`), `AUTH_MS_CERTS_URL`, `ADMIN_MS_URL` (`http://localhost:8081`) |

SQLite files and `keys/` are created in the service dir and gitignored. `env/.env` is gitignored, but `admin-ms/env/.env` and `workflow-ms/env/.env` are tracked anyway (today they hold only ports, paths and URLs). Tracked examples: `auth-ms/env/.env.example` and `workflow-ms/env/.env.example`; admin-ms has none. For auth-ms, copy the example to `env/.env`, or rely on the defaults.

## Auth model (as implemented)

- auth-ms creates a 2048-bit RSA key pair in `KEYS_DIR` (`app.rsa`, `app.rsa.pub`) on first start and signs RS256 JWTs. No rotation; JWKS always has a single `kid: auth-ms-key-default`. `GET /certs` and `/api/v1/certs` serve JWKS, or PEM with `?format=pem`.
- Access tokens last 5 min. Claims: `sub` (username or client_id), `iss: icarus-auth-ms`, `iat`, `exp`, `type` (`user`|`client`), and optionally `tenant_id`, `module_code`, `roles`, `permissions`, `owned_modules`. No `aud`, no `jti`.
- Login (`POST /api/v1/login`) tries LDAP first if enabled (JIT-provisions the user and syncs groups), then falls back to bcrypt. Roles and permissions are resolved for `system-tenant` / `icarus-auth-ms`. It returns `access_token` plus an opaque 24 h `refresh_token`, stored in `refresh_tokens` and rotated on `/refresh`.
- Tenant/module scoping: `POST /api/v1/token/scope {tenant_id, module_code}` exchanges a **user** token for a scoped one, and only if the user holds a role in that tenant and module (403 otherwise).
- Clients: there is **no public registration**. Admins create clients (`POST /api/v1/admin/clients`, insert-only, key must be a valid RSA PEM) and rotate keys (`PUT /api/v1/admin/clients/{id}`, audited as `CLIENT_KEY_ROTATE`). `POST /api/v1/client/token {client_assertion}` verifies a JWT signed by that key (`iss` or `sub` = client_id) and issues a `type: client` token. Users and clients share the `sub` namespace, so the repository refuses a username that is a client_id and vice versa (`ErrPrincipalNameTaken`).
- Token type: every user/admin middleware (auth-ms `UserRequired`/`AdminRequired`, admin-ms `AdminRequired`, workflow-ms `AuthRequired`/`AdminRequired`) requires `type: user`; auth-ms also fails closed when the user can't be loaded.
- admin-ms and workflow-ms verify tokens with the PEM fetched from `AUTH_MS_CERTS_URL` (cached 10 min). They check signature, expiry and `type`, not `iss` or `aud`.
- **Authorization = string checks on claims**: `"admin" in roles` means superadmin. In admin-ms and workflow-ms `AdminRequired`, any non-empty `owned_modules` also passes. Only module handlers re-check ownership (`isModuleOwner`/`canViewModule` in admin-ms `module.go`).
- **Service-to-service calls are unauthenticated.** admin-ms calls auth-ms `/api/v1/internal/*` (sync tenants, apps, modules, role members) with plain `http.Post`. workflow-ms calls admin-ms `/api/v1/internal/roles/{name}/members`. Nothing guards `/internal/*` except network placement.
- The admin-ms "gateway" (`/api/v1/gateway/{module_code}/{path...}`) only matches the path against the module's registered permissions and reverse-proxies to `base_url`. It does **no** token validation or rate limiting, whatever the route comment says.
- Seed: auth-ms creates user `admin` / `admin123` on first start (`repository/rbac.go` `SeedDefaultRBAC`).
- An approved workflow cart does not grant the role in auth-ms; I found no provisioning call (unverified end to end).

## Frontend

- Standalone components in `src/app/components/<feature>/`, functional guards (`authGuard`, `adminGuard`), a functional `authInterceptor` (adds Bearer, single-flight refresh on 401) and root services in `src/app/services/` (`auth`, `admin`, `workflow`, `platform`, `activity`, `theme`). State is Angular signals, with rxjs for HTTP.
- Tokens live in `localStorage`. Roles are decoded client-side from the JWT, for UI gating only.
- API bases are `/api/auth`, `/api/admin`, `/api/workflow` (`src/environments/`). In dev, `src/proxy.conf.json` rewrites them to `localhost:808{0,1,2}/api/v1`; in Helm, the Ingress does the same. The frontend never uses the admin-ms gateway.
- SSE: `workflow/events?token=<jwt>` (EventSource can't set headers), so the token ends up in URLs and logs.
- UI kit: `@weeehaoooz/talos-ui`, `@weeehaoooz/talos-calendar`, `@lucide/angular`. Prettier config is in `package.json` (printWidth 100, singleQuote). There is no ESLint, and indentation is mixed (tabs in some services, 2 spaces elsewhere): match the file you are in.

## Commands

The Go commands below have been run (Go 1.27.5, 2026-12-31); the frontend ones have not. In the Claude Code sandbox, set `GOCACHE=$TMPDIR/go-build GOMODCACHE=$TMPDIR/gomod`, because the default caches are not writable there.

```bash
./start.sh                                        # backgrounds all 3 services (go run) + npm start; Ctrl+C kills all
cd backend/icarus-auth-ms && go run ./cmd/auth-server       # likewise admin-server, workflow-server
cd backend/<service> && go test ./...             # tests: auth tests/ + securitylog; admin handler + securitylog; workflow crypto, handler, repository, securitylog
cd frontend/icarus-frontend && npm install && npm start    # ng serve --configuration development --port 4201 (uses proxy)
cd frontend/icarus-frontend && npm test           # ng test via @angular/build:unit-test (vitest + jsdom); 2 spec files only
npm run build:helm                                # prod build with environment.helm.ts -> dist/crm/browser
```

Health: `GET :808{0,1,2}/health`. There is no Makefile, golangci config or CI.

## Rules and gotchas

- **Start auth-ms first.** It generates keys and serves `/certs`, and the others fetch the key lazily on their first authenticated request. `start.sh` starts everything at once, so early requests may 401 until auth is up.
- **Treat this as pre-production security-wise**: several public endpoints allow takeover (track fixes in the hub `../projects/icarus.md`). When touching auth code, don't widen exposure, and add a `type` check where you can.
- Never commit `keys/`, `*.db`, or real env files. `backend/icarus-workflow-ms/workflow-server` is a tracked ~15 MB Mach-O arm64 binary; don't add more. Build output belongs in `bin/` (gitignored).
- Keep the duplicated `CustomClaims` in sync across all three services and `DecodedToken` in `auth.service.ts` when adding claims.
- Helm: no volumes, Secrets or Postgres wiring. Every pod gets ephemeral SQLite and **its own RSA key**, so with replicas/HPA above 1, tokens from one auth pod fail on verifiers that cached another pod's key. The Ingress exposes all of `/api/auth/*` and `/api/admin/*`, including `/internal/*`.
- The frontend Dockerfile runs `npm ci`, but no `package-lock.json` is committed, so the image build will fail until one is added (unverified by running).
- `talos:local` / `watch:talos` point at `../../../talos`, which is `archie-workspace/talos` and does not exist. Use `npm run talos:remote` (plain `npm i`) unless you check talos out there.
- README.md links use stale `file:///Users/tengweihao/Projects/atlas/icarus/...` paths: ignore them and use repo-relative paths.
- Frontend changes: default to manual testing (`.agents/rules/frontend-testing.md`). The `.claude/` dir is empty.
