# Keycloak spike: runbook and open checks

Throwaway spike for the proposed "Keycloak underneath, Icarus on top" design. Decision and results:
`brain/decisions/icarus-identity-provider.md` (spike log). Sync design: `brain/systems/icarus-keycloak-sync.md`.
Not for production: dev-mode HTTP, single instance, no TLS, temporary admin.

## Prerequisites
Docker Desktop Kubernetes (context `docker-desktop`; always pass `--context docker-desktop`), `jq`, `python3`, `openssl`, `go` (for the adapter CLI), `htpasswd` (optional, only for bcrypt experiments).

## Start from nothing
All commands run from `icarus/spike/keycloak/`. Versions are the ones tested: Keycloak and Operator **26.8.4**, Postgres 17, OpenLDAP 1.5.0.

1. **Pre-pull images on the host.** The cluster's registry mirror returned HTTP 500 for quay.io, so pull on the host and the nodes pick the images up:
   `docker pull quay.io/keycloak/keycloak-operator:26.8.4 quay.io/keycloak/keycloak:26.8.4 postgres:17-alpine osixia/openldap:1.5.0`
   (pull each one; `docker pull` takes one image per call).
2. **Install the Operator.** Use raw files from `https://raw.githubusercontent.com/keycloak/keycloak-k8s-resources/26.8.4/kubernetes/`:
   - `kubectl --context docker-desktop create namespace keycloak-spike`
   - apply the four CRDs cluster-wide: `keycloaks`, `keycloakrealmimports`, `keycloakoidcclients`, `keycloaksamlclients` (`<name>.k8s.keycloak.org-v1.yml`). The last two are required from 26.8, or the Operator crash-loops.
   - `kubectl --context docker-desktop -n keycloak-spike apply -f <base>/kubernetes.yml`, then wait for `deploy/keycloak-operator`.
3. **Postgres + Keycloak:** `./apply.sh` (generates the DB secret in the cluster, applies `postgres.yaml` and `keycloak.yaml`). Wait until `kubectl --context docker-desktop -n keycloak-spike get keycloak icarus-keycloak` shows Ready. If a pod sits in CrashLoopBackOff after a manifest change, delete the pod so the StatefulSet picks up the new spec.
4. **Port-forward** (keep it running; it does not survive restarts):
   `kubectl --context docker-desktop -n keycloak-spike port-forward svc/icarus-keycloak-service 8180:8080`
5. **Realm, tenants, clients, test users:** `./setup-realm.sh` (idempotent; 201 = created, 409 = already there). Creates realm `icarus` (Organizations on, 300 s access tokens), tenants `acme` and `globex`, module clients `icarus-auth-ms` and `icarus-workflow-ms`, the public `icarus-console` client (PKCE S256), users `alice` and `bob`, tenant roles and scopes, and the `icarus-adapter` service account (with the `kc-admin-api` scope, required since Keycloak 26.8.2).
6. **LDAP:** `./ldap-setup.sh` (OpenLDAP + user `carol` + federation provider `spike-ldap`).
7. **MFA test user:** `./mfa-setup.sh` (user `dave` with TOTP and passkey enrolment pending, login events on).
8. **Enforce MFA:** `./mfa-enforce.sh` (idempotent). Password logins must also pass TOTP, users without it are made to enrol, passkey logins skip TOTP, and the password grant on the realm's `admin-cli` is off. `login-test.py` enrols and answers TOTP for test users, keeping secrets in `$TMPDIR/spike-totp-<user>`; if those files are lost, delete the user's `otp` credential to enrol again.

9. **Coras Labs screens:** from `icarus/themes/coras-labs/`, run `./deploy.sh` (builds a themed image, loads it into the node and rolls it out), restart the port-forward, then `./select-theme.sh`. Screens are drawn in the browser, so `login-test.py` reads `window.kcContext` for the form data.

## Where the secrets are
Nothing secret is in the repo. Generated values live in `$TMPDIR` (files named `spike-*`) or in the cluster:
- Keycloak admin (`temp-admin`): `kubectl --context docker-desktop -n keycloak-spike get secret icarus-keycloak-initial-admin -o jsonpath='{.data.password}' | base64 -d`
- test users: `spike-user-pass` (alice, bob), `spike-ldap-carol`, `spike-dave-pass`; adapter secret: `spike-adapter-secret`.

**If the `$TMPDIR` files are gone** (macOS clears it): the setup scripts would write new random passwords, but existing users keep their old ones (create returns 409), so logins fail. Reset with the Admin API (`PUT /admin/realms/icarus/users/<id>/reset-password`, body `{"type":"password","value":"...","temporary":false}`), and re-read the adapter secret from `GET /admin/realms/icarus/clients/<id>/client-secret`.

## Try it
- **Login and token** (code + PKCE, prints decoded claims): `python3 -I login-test.py alice "openid organization:acme tenant-acme"`. Use `SPIKE_PASS_FILE=<file>` for a different user. Expect `organization:[acme]` and only `acme:*` roles.
- **Adapter CLI** (from `icarus/backend/icarus-common`): `go build -o $TMPDIR/idpspike ./cmd/idpspike`, then
  `KC_CLIENT_SECRET=$(cat $TMPDIR/spike-adapter-secret) $TMPDIR/idpspike grant|revoke <user> <tenant> <module> <role>`, `list <module>`, `drift <desired.json> <module>`, or `sync <state.json> [--apply] [--max-revokes N] <module>` (dry run unless `--apply`; the format is in `cmd/idpspike/main.go`).
- In a sandboxed Claude session, Go needs `GOCACHE=$TMPDIR/go-build GOMODCACHE=$TMPDIR/gomod`, and kubectl, docker and curl to localhost need the sandbox off.

## Restart behaviour
After a Docker Desktop restart the pods come back on their own and the realm persists (Postgres uses a PVC). The port-forward does not, so restart it (step 4).

## Tear down
Only when the spike is finished. `kubectl --context docker-desktop delete namespace keycloak-spike` removes the workloads. The Operator's cluster-scoped objects stay behind: the four CRDs (`*.k8s.keycloak.org`) and the `keycloak*` ClusterRoles and ClusterRoleBindings.

## Checks still to do
1. **Passkey and TOTP login (needs a browser). Passed 2027-01-02.** To repeat: Open `http://localhost:8180/realms/icarus/account`, log in as `dave`, enrol an authenticator app and a passkey, then log out and in again with each. Read the result back (admin token from the master realm):
   - credentials: `GET /admin/realms/icarus/users/<dave-id>/credentials` should list `otp` and `webauthn-passwordless` next to `password`;
   - events: `GET /admin/realms/icarus/events?user=<dave-id>` should show `UPDATE_TOTP`, `UPDATE_CREDENTIAL` and successful `LOGIN` events.
   - MFA is now forced for everyone (step 8). Still to decide: the recovery path for a lost device, and whether first-time enrolment may rely on the password alone.
2. **Admin console lockdown config.** Detection is shown (admin events name the actor). Still to try: block `/admin` and the master realm from anything except a break-glass path (ingress or NetworkPolicy), replace `temp-admin` with a named break-glass account, and an alert on any admin event whose actor is not `icarus-adapter`.
3. **LDAP user disabled or removed.** Disable `carol` in LDAP and check what Keycloak does before and after a sync or her next login, and whether her existing tokens and sessions die.
4. **Session and token kill on disable.** `EnsureUser` sets `enabled=false` but does not end sessions; test `POST /users/<id>/logout`, and measure how long an issued access token stays usable after a revoke (300 s by design).
5. **Adapter integration test** against a live Keycloak (gated on an environment variable), to run on every Keycloak upgrade. The 26.8.2 audience check already broke service accounts once.
6. **Tenant isolation at the resource server.** A client can request several tenant scopes and gets both tenants' roles under one `organization` claim, and a non-member gets no 403. Resource servers must check that the role prefix equals the `organization` claim and reject tokens with no `organization`. Write that check into `icarus-common` and test it.
7. **TLS and hostname.** Keycloak sets `Secure` cookies even over HTTP. Before anything but localhost, use TLS and a real `hostname`.
8. **Build list** (outbox table and worker, scheduled reconciler with alerts, desired state from the Icarus DB, role-catalogue sync, machine clients, user migration job): see the gaps in `brain/systems/icarus-keycloak-sync.md`.
9. **Git:** `feature/keycloak-spike` is pushed but not merged into `feature/dev-wh`; no PR to `main` until the decision is accepted.
