# CLAUDE.md — Icarus

Icarus is an IAM/RBAC platform: three Go microservices (auth, admin/governance, access-request workflow) and an Angular admin console. It is meant to become the shared IAM for Nomos and Atlas Workspace. Planning, research and decisions live in the parent workspace hub `../projects/icarus.md`; keep this file about the code.

## Layout

```
backend/icarus-auth-ms/      :8080  module icarus-auth-ms      cmd/auth-server/main.go
backend/icarus-admin-ms/     :8081  module icarus-admin-ms     cmd/admin-server/main.go
backend/icarus-workflow-ms/  :8082  module icarus-workflow-ms  cmd/workflow-server/main.go
frontend/icarus-frontend/    :4201  Angular 22 (angular.json project name "crm", package name "iam")
helm/icarus/                 chart: 4 Deployments + Services, 3 PVCs, optional HPAs/Ingress; values-local.yaml for Docker Desktop
scripts/k8s-local.sh         build images + run the chart on Docker Desktop Kubernetes (pinned to docker-desktop)
DEPLOYMENT.md                startup order, secrets, HA notes (short, partly aspirational)
.agents/rules/               agent rules (frontend-testing.md: default to manual testing)
```

Each Go service is its own module (Go 1.26.3, stdlib `net/http` ServeMux with method+path patterns, `golang-jwt/jwt/v5`, `modernc.org/sqlite` (pure Go, CGO off)). There is no shared Go package: `crypto/verifier.go`, `securitylog/` and `CustomClaims` are **copy-pasted** across services. Change all copies together.

Per-service package layout: `cmd/<name>-server/main.go` (env loading, wiring) and `internal/{crypto,handler,models,repository,securitylog}`. auth-ms also has `internal/ldap`, `internal/ratelimit` and black-box tests in `tests/`.

- **Routes** are registered in one place per service: `internal/handler/handler.go` `RegisterRoutes`. Handlers are methods on `HandlerServer`. Auth is applied per route by wrapping (`UserRequired`/`PlatformAdminRequired` in auth-ms, `ModuleAccessRequired`/`PlatformAdminRequired` in admin-ms, `AuthRequired`/`PlatformAdminRequired` in workflow-ms). Unwrapped routes are fully public.
- **Storage**: `internal/repository` holds one `SQLRepository` with raw SQL. auth-ms supports `sqlite` and `postgres` (every query is written twice, `?` vs `$n`, branched on `r.driver`); admin-ms and workflow-ms are SQLite only.
- **Migrations** live in `internal/repository/migrations/` (embedded with `//go:embed migrations`) and run on startup. Only auth-ms on **Postgres** uses golang-migrate (`migrations/postgres`, up and down). **All SQLite paths**, auth-ms included, use a hand-rolled runner: a `schema_migrations` table, `.up.sql` files only, and statements split on `;`, so don't put `;` inside strings or triggers. The auth-ms `sqlite/*.down.sql` files are never run. To add a migration, create the next `00000N_name.up.sql`. For auth-ms, add it under both `sqlite/` and `postgres/`, plus a `.down.sql`.
- **Responses**: `respondWithJSON` / `respondWithError` (`{"error": "..."}`). Security events go through `SecLogger.LogEvent(...)` (slog JSON to stdout, plus `SECURITY_LOG_FILE` if set). Follow both patterns in new handlers.

## Config

Each service calls `godotenv.Load("env/.env")` relative to the **working directory**, so run it from its service dir. Then it reads env vars with hardcoded defaults:

| Service | Vars (default) |
|---|---|
| auth | `PORT` (8080), `INTERNAL_PORT` (9080), `ICARUS_ENV` (`dev` relaxes startup checks), `ICARUS_BOOTSTRAP_ADMIN_USERNAME`/`_PASSWORD`/`_PASSWORD_FILE`, `ICARUS_ALLOW_SELF_REGISTRATION` (false), `ICARUS_LDAP_INSECURE_DEV` (false; allows cleartext LDAP), `ICARUS_SIGNING_KEY_FILE` (default `<KEYS_DIR>/app.rsa`), `KEYS_DIR` (`./keys`), `DATABASE_DRIVER` (`sqlite`/`postgres`), `DATABASE_PATH` (`./auth.db`), `DATABASE_URL` (required for postgres), `SECURITY_LOG_FILE`, `ICARUS_SERVICE_KEYS_DIR` (dir of `svc-*.pem` private keys to register as service clients), `ICARUS_GENERATE_SERVICE_KEYS` (comma list; dev only) |
| all three | `ICARUS_TRUSTED_PROXIES` (comma CIDRs/IPs; unset = trust nobody), `ICARUS_CORS_ORIGINS` (comma exact origins; unset = no CORS headers) |
| admin | `PORT` (8081), `INTERNAL_PORT` (9081), `DATABASE_PATH` (`./platform.db`), `AUTH_MS_CERTS_URL`, `AUTH_MS_URL` (auth **internal** base, `http://localhost:9080`), `ICARUS_SERVICE_CLIENT_ID`, `ICARUS_SERVICE_KEY_FILE` |
| workflow | `PORT` (8082), `DATABASE_PATH` (`./workflow.db`), `AUTH_MS_CERTS_URL`, `ADMIN_MS_URL` (admin **internal** base, `http://localhost:9081`), `AUTH_MS_URL` (`http://localhost:9080`, for its service token), `ICARUS_SERVICE_CLIENT_ID`, `ICARUS_SERVICE_KEY_FILE` |

SQLite files and `keys/` are created in the service dir and gitignored. `env/.env` is gitignored, but `admin-ms/env/.env` and `workflow-ms/env/.env` are tracked anyway (today they hold only ports, paths and URLs). Tracked examples: `auth-ms/env/.env.example` and `workflow-ms/env/.env.example`; admin-ms has none. For auth-ms, copy the example to `env/.env`, or rely on the defaults.

## Auth model (as implemented)

- **Signing key (WP7):** auth-ms loads its RSA key from `ICARUS_SIGNING_KEY_FILE` (default `<KEYS_DIR>/app.rsa`; PKCS#1 or #8, 2048+ bits; `crypto.LoadSigningKey`) and derives the JWKS public key from it. A missing key is generated only with `ICARUS_ENV=dev` (`start.sh`); otherwise it refuses to start. An unreadable key is never replaced. It signs RS256 JWTs. No rotation; JWKS always has a single `kid: auth-ms-key-default`. `GET /certs` and `/api/v1/certs` serve JWKS, or PEM with `?format=pem`.
- Access tokens last 5 min. Claims: `sub` (username or client_id), `iss: icarus-auth-ms`, `iat`, `exp`, `type` (`user`|`client`), and optionally `tenant_id`, `module_code`, `roles`, `permissions`, `owned_modules`. No `aud`, no `jti`.
- Login (`POST /api/v1/login`) tries LDAP first if enabled (JIT-provisions the user and syncs groups), then falls back to bcrypt. Roles and permissions are resolved for `system-tenant` / `icarus-auth-ms`. It returns `access_token` plus an opaque 24 h `refresh_token`, rotated on `/refresh`. Refresh tokens are stored as hex SHA-256 (`repository.HashRefreshToken`; repository functions take the plaintext and hash it themselves); migration 000005 deleted all pre-hash tokens, so everyone logged in once.
- Tenant/module scoping: `POST /api/v1/token/scope {tenant_id, module_code}` exchanges a **user** token for a scoped one, and only if the user holds a role in that tenant and module (403 otherwise).
- Clients: there is **no public registration**. Admins create clients (`POST /api/v1/admin/clients`, insert-only, key must be a valid RSA PEM) and rotate keys (`PUT /api/v1/admin/clients/{id}`, audited as `CLIENT_KEY_ROTATE`). `POST /api/v1/client/token {client_assertion}` verifies a JWT signed by that key (`iss` or `sub` = client_id) and issues a `type: client` token. Users and clients share the `sub` namespace, so the repository refuses a username that is a client_id and vice versa (`ErrPrincipalNameTaken`).
- Token type: every user/admin middleware (auth-ms `UserRequired`/`PlatformAdminRequired`, admin-ms `ModuleAccessRequired`/`PlatformAdminRequired`, workflow-ms `AuthRequired`/`PlatformAdminRequired`) requires `type: user`; auth-ms also fails closed when the user can't be loaded.
- admin-ms and workflow-ms verify tokens with the PEM fetched from `AUTH_MS_CERTS_URL` (cached 10 min). They check signature, expiry, `iss` (`icarus-auth-ms`, `crypto.ExpectedIssuer`; auth-ms's own `VerifyToken` too) and `type`, not `aud`. Hand-signed test tokens must set `Issuer`.
- **Authorization = string checks on claims (WP3 gates).** A **platform admin** is a `type: user` token with `"admin"` in roles and **no** `tenant_id`/`module_code` (`isPlatformAdmin`, copied in all three services; change together). Login resolves roles in the system scope only, while `/token/scope` tokens carry that tenant's roles, so a tenant- or module-level role named `admin` must never count. `PlatformAdminRequired` guards every auth-ms admin route, every workflow-ms admin route (owners lose template editing: templates are global) and, in admin-ms, tenants, `POST modules` and application create/update/delete. admin-ms `ModuleAccessRequired` (platform admin or non-empty `owned_modules`) guards the module list (filtered), the application list, and the per-module routes, whose handlers re-check ownership of that module (`isModuleOwner`/`canViewModule` in `module.go`). The route table is in admin-ms `internal/handler/gates.go`. Ownership = a role named `<module_id> owner` in any tenant.
- **Internal surface (WP2):** `/api/v1/internal/*` is served **only** on a second listener (`INTERNAL_PORT`: auth 9080, admin 9081; `internal/handler/internal_routes.go` `RegisterInternalRoutes`), never on the public port, and every internal route is wrapped in `ServiceRequired`: a `type: client` token holding role `icarus:internal`, else 401/403 plus an `INTERNAL_ACCESS_DENIED` event. auth's internal listener also serves `client/token` and `certs` so services can fetch tokens there.
- **Service identity:** auth-ms `internal/svcclients.Bootstrap` reads `svc-<name>.pem` private keys (PKCS#1 or #8) from `ICARUS_SERVICE_KEYS_DIR` at startup, derives the public key, creates or re-keys the client and grants `icarus:internal`. Callers use `internal/svcauth` (copied in admin-ms and workflow-ms; change both): it signs a client assertion with `ICARUS_SERVICE_KEY_FILE`, gets a token from auth `/api/v1/client/token` and caches it. With no identity configured `s.Internal` is nil and calls fail with `ErrNotConfigured`. Helm generates the keys into Secret `<release>-service-keys` (`resource-policy: keep`; or set `serviceAuth.existingSecret`); `start.sh` generates them into `.service-keys/` (gitignored).
- The admin-ms gateway is **removed**. `governance/modules/register` needs a token: a platform admin, or a client with role `icarus:module:<code>`. Role names in internal paths are validated (`^[A-Za-z0-9_.:-]{1,128}$`) and path-escaped.
- admin-ms ignores failed syncs to auth-ms (tenant/app/module), so the two can drift silently (pre-existing, not fixed).
- **Bootstrap admin (WP4):** there is no default account. `internal/bootstrap` runs at startup: it creates `ICARUS_BOOTSTRAP_ADMIN_USERNAME` (default `admin`) from `ICARUS_BOOTSTRAP_ADMIN_PASSWORD` or `_PASSWORD_FILE` (12+ chars), flagged `must_change_password`, and grants `icarus-auth-ms:admin`. With no password, outside `ICARUS_ENV=dev` it **refuses to start** unless an active platform admin exists; in dev it generates one and prints it once. If that account still accepts `admin123`: dev warns, otherwise it refuses to start, and a supplied password replaces it (and revokes its refresh tokens). A supplied password never overwrites a non-default one. The password is never logged.
- **`must_change_password`** (migration 000004): login and refresh issue tokens with **no roles** (`systemGrants`), and include `"must_change_password": true` only when set; `/token/scope` returns 403. `PUT /me/password` clears it (new password must differ and be 12+ chars). The frontend sends such a user to Profile settings and refreshes the token after the change.
- **Self-registration** (`POST /api/v1/register`) returns 403 unless `ICARUS_ALLOW_SELF_REGISTRATION=true`; then it is rate-limited per IP (10/min) and returns generic errors. Tests opt in with `server.AllowSelfRegistration = true` and seed the test admin with `tests/seed_test.go` `seedTestAdmin` (admin/admin123).
- **Workflow segregation of duties (WP5, `workflow-ms/internal/handler/sod.go`):** only the requester can change a cart (`requireCartOwner` on every cart write). A cart (`GET carts/{id}`) and an execution's audit trail (`instances/{execution_id}/audit-trail`) are visible only to the requester, platform admins and that request's approvers (assigned user, holder of the assigned role, or whoever acted); everyone else gets 404. `isAuthorizedApprover(claims, step, requester)` is always false for the requester, **with no admin override**, and fails closed when the requester can't be resolved. Delegating to the requester is refused, and the inbox never lists your own requests. Audit events share one `correlation_id` per cart, so an approver of one item can also see the other items' events in that cart.
- **LDAP TLS (WP6):** `ldaps://` connects over TLS; `ldap://` must complete StartTLS (`ServerName` from the URL, TLS 1.2+), and a StartTLS failure aborts the bind. Other schemes are refused. Cleartext only with env `ICARUS_LDAP_INSECURE_DEV=true` (warns on every connect); it is an env var, not an LDAP config field, so admins can't downgrade it through the API (`internal/ldap/ldap.go` `transportFor`). No custom CA file: private CAs must be in the system trust store.
- **Client IP (WP6):** `securitylog/clientip.go` (3 copies) uses `X-Forwarded-For` only when the direct peer is in `ICARUS_TRUSTED_PROXIES`, taking the right-most untrusted hop; otherwise `RemoteAddr`. `X-Real-IP` is ignored. Rate limits and audit IPs use it. Helm: `global.trustedProxies` (local: the kind pod range `10.244.0.0/16`, which lets any pod spoof XFF: fine locally, not shared).
- **CORS (WP6):** `handler/cors.go` (3 copies), exact-origin allowlist from `ICARUS_CORS_ORIGINS` (`global.corsOrigins`). Unset = no CORS headers (the console is same-origin); `*` is refused; preflights from other origins get 403.
- **Errors and request IDs (WP6, `handler/errors.go`, 3 copies; change together):** `LoggerMiddleware` gives every request a fresh server-generated ID (incoming `X-Request-ID` ignored), returned as the `X-Request-ID` header and `"request_id"` in every error body, and logged on the access line. Never put `err.Error()` in a response: use `s.serverError(w, r, status, "public message", err)`, which logs the real error. `respondWithError` is for messages we write ourselves. Exceptions: workflow graph validation (400) and auth-ms client-exists/principal-name-taken (409). To trace a reported error, grep the log for `request_id=<id>`.
- An approved workflow cart does not grant the role in auth-ms; I found no provisioning call (unverified end to end).

## Frontend

- Standalone components in `src/app/components/<feature>/`, functional guards (`authGuard`, `adminGuard`), a functional `authInterceptor` (adds Bearer, single-flight refresh on 401) and root services in `src/app/services/` (`auth`, `admin`, `workflow`, `platform`, `activity`, `theme`). State is Angular signals, with rxjs for HTTP.
- Tokens live in `localStorage`. Roles are decoded client-side from the JWT, for UI gating only.
- API bases are `/api/auth`, `/api/admin`, `/api/workflow` (`src/environments/`). In dev, `src/proxy.conf.json` rewrites them to `localhost:808{0,1,2}/api/v1`; in Helm, the Ingress does the same. The frontend never uses the admin-ms gateway.
- SSE: `workflow/events?token=<jwt>` (EventSource can't set headers), so the token ends up in URLs and logs.
- UI kit: `@talos-ui/angular`, `@talos-ui/core`, `@talos-ui/tokens` (public npm, 1.2.x), `@lucide/angular`. Prettier config is in `package.json` (printWidth 100, singleQuote). There is no ESLint, and indentation is mixed (tabs in some services, 2 spaces elsewhere): match the file you are in.

## Commands

The Go commands below have been run (Go 1.27.5, 2026-12-31); the frontend ones have not. In the Claude Code sandbox, set `GOCACHE=$TMPDIR/go-build GOMODCACHE=$TMPDIR/gomod`, because the default caches are not writable there.

```bash
./start.sh                                        # backgrounds all 3 services (go run) + npm start; Ctrl+C kills all
cd backend/icarus-auth-ms && go run ./cmd/auth-server       # likewise admin-server, workflow-server
cd backend/<service> && go test ./...             # tests: auth tests/ + securitylog; admin handler + securitylog; workflow crypto, handler, repository, securitylog
cd frontend/icarus-frontend && npm install && npm start    # ng serve --configuration development --port 4201 (uses proxy)
cd frontend/icarus-frontend && npm test           # ng test via @angular/build:unit-test (vitest + jsdom); 2 spec files only
npm run build:helm                                # prod build with environment.helm.ts -> dist/crm/browser
scripts/k8s-local.sh up                           # build 4 images (tag local) + helm install on docker-desktop -> http://localhost:4280
scripts/k8s-local.sh status|logs <name>|down [--purge-data] [--dry-run]
```

Health: `GET :808{0,1,2}/health`. There is no Makefile, golangci config or CI.

## Rules and gotchas

- **Start auth-ms first.** It generates keys and serves `/certs`, and the others fetch the key lazily on their first authenticated request. `start.sh` starts everything at once, so early requests may 401 until auth is up.
- **Treat this as pre-production security-wise**: Security WP1–WP7 (Phase 1) are fixed; HA (Postgres for all services, shared rate-limit/lockout store, key rotation) is the open follow-up (track them in the hub `../projects/icarus.md`). When touching auth code, don't widen exposure, and add a `type` check where you can.
- Never commit `keys/`, `*.db`, or real env files. `backend/icarus-workflow-ms/workflow-server` is a tracked ~15 MB Mach-O arm64 binary; don't add more. Build output belongs in `bin/` (gitignored).
- Keep the duplicated `CustomClaims` in sync across all three services and `DecodedToken` in `auth.service.ts` when adding claims.
- **Containers:** Go services build to `gcr.io/distroless/static-debian12:nonroot` (uid 65532, no shell, no env files baked in); the frontend is `nginxinc/nginx-unprivileged` on port 8080. Its nginx (`frontend/icarus-frontend/docker/default.conf.template`, upstreams from `*_MS_UPSTREAM` env) is the **only entry point**: it serves the SPA, maps `/api/{auth,admin,workflow}/*` to each service's `/api/v1/*`, streams SSE, overwrites `X-Forwarded-For`, and returns 404 for `/internal/*`, the old gateway path and `governance/modules/register` (defence in depth; the services now enforce these too).
- **Helm:** each backend is one replica on a PVC (`/app/data` only), `strategy: Recreate`, read-only root FS. The chart **fails to render** with `replicaCount > 1` or autoscaling on, because SQLite, rate limits and lockouts are per pod. PVCs carry `helm.sh/resource-policy: keep`, so `helm uninstall` keeps data. Secrets: the generated service-keys one, the signing key `<release>-signing-key` (chart-generated 4096-bit, kept on upgrade and uninstall via `lookup` + `resource-policy: keep`, or `signingKey.existingSecret`; mounted read-only at `/app/signing-key/signing.pem`; `k8s-local.sh down --purge-data` deletes chart-labelled Secrets), plus an optional pre-created bootstrap-admin Secret (`bootstrapAdmin.existingSecret`, mounted as a file; `global.icarusEnv: dev` in values-local); there is no Postgres wiring yet. Backend Services are ClusterIP (auth and admin also expose `internal` 9080/9081 in-cluster); only the frontend Service is exposed (LoadBalancer on `localhost:4280` locally, ALB Ingress on EKS).
- `values-local.yaml` uses `pullPolicy: Always`: the `:local` tag is mutable and Docker Desktop's kind nodes pull through its registry mirror, so `IfNotPresent` runs stale images and `Never` fails.
- **Kube contexts:** the developer's current kubectl context may be a real EKS cluster (stg/prd). Never run bare `kubectl`/`helm`; pass `--context docker-desktop` or use `scripts/k8s-local.sh`, which refuses other contexts.
- `talos:local` / `watch:talos` point at `../../../talos-ui` (`archie-workspace/talos-ui`) for local Talos development. Images and normal installs use the published `@talos-ui/*` packages via the lockfile.
- README.md links use stale `file:///Users/tengweihao/Projects/atlas/icarus/...` paths: ignore them and use repo-relative paths.
- Frontend changes: default to manual testing (`.agents/rules/frontend-testing.md`). The `.claude/` dir is empty.
