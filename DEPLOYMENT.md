# Icarus Identity & Access Management (IAM) Deployment Guide

This document outlines the deployment strategy, environment prerequisites, and bootstrapping order for the **Icarus** core authentication and governance domain.

## 1. Bootstrapping Order
Icarus services **MUST** be deployed and fully operational before any application platform services (e.g., SAV) start.
1. **Persistent Database/Identity Store:** Ensure SQLite/PostgreSQL is initialized.
2. **`icarus-auth-ms` (Authentication Service):** Starts first to generate public/private key pairs and serve the JWKS (JSON Web Key Set) endpoint.
3. **`icarus-admin-ms` (Identity & Policy Engine):** Starts once `icarus-auth-ms` is healthy to verify admin tokens and host the governance registration APIs.
4. **`icarus-frontend`:** Deployed last to allow administrator dashboard access.

## 2. Secrets & Certificate Management
> [!IMPORTANT]
> Never hardcode or check in cryptographic keys. Use a secure vaults provider (e.g., HashiCorp Vault, AWS Secrets Manager, Google Secret Manager).

- **Token signing keys (Security WP7, Phase 2 WP2):** auth-ms signs with one key from a ring (`ICARUS_SIGNING_KEYS_DIR`, one `<kid>.pem` per key, 2048+ bits); outside `ICARUS_ENV=dev` it will not start without one and never generates one. Helm keeps the ring in Secret `<release>-signing-key` (generated with one 4096-bit key, every entry kept across upgrades and uninstalls; `signingKey.existingSecret` to bring your own), mounted at `/app/signing-keys`; `signingKey.activeKid` picks the signer and is required once there are two keys.
  **Rotation:** (1) `auth-server keys generate --dir <ring>` prints a new kid (distroless: `docker run --rm --entrypoint /app/auth-server -v $PWD/ring:/out icarus-auth-ms:local keys generate --dir /out`); (2) add `<kid>.pem` to the Secret and restart auth-ms: published, not signing; (3) wait >= 10 min (verifier and JWKS caches); (4) `helm upgrade --set signingKey.activeKid=<kid>`; (5) wait >= 5 min (access-token lifetime), remove the old entry and restart. Removing a key only invalidates tokens still signed by it.
- **Issuer (Phase 2 WP3):** set `global.issuer` (the chart fails to render without it); all three services get it as `ICARUS_ISSUER` and reject tokens with any other `iss` or without `aud: icarus`.
- **Upgrading past Phase 2 WP3:** start auth-ms first. It backfills a UUID `public_id` for every user and client; tokens now use it as `sub`, so access tokens from before the upgrade stop working (refresh tokens survive, no new login). workflow-ms then rewrites stored usernames to UUIDs in the background; until it finishes, old carts and inbox items don't match their users.
- **Upgrading past Phase 2 WP4:** start auth-ms first. Migration 000007 widens the role-assignment key to (user, tenant, module, role) and adds the scope columns to `refresh_tokens`. Tokens now carry role IDs (`icarus-auth-ms:admin`, `<module>:<name>`), so access tokens issued before the upgrade lose admin and role checks until they refresh (at most 5 min; refresh tokens survive). Modules that check role claims must compare IDs, not names. workflow-ms resolves template role names to IDs when an execution starts and rewrites existing executions' role assignments in the background (needs auth-ms up); unresolvable values are logged and stay unassignable until the template names a real role.
- **Certificates Distribution:** Public certs are exposed at `/certs?format=pem` for downstream services (like SAV) to verify signature authenticity.

## 3. High-Availability (HA) Strategy
- **Scaling (current state):** run **one replica per backend**. Every service uses SQLite on its own volume, and auth-ms keeps rate limits and lockouts in memory, so more replicas split data. The Helm chart refuses `replicaCount > 1` or autoscaling until shared state exists (Postgres for all services, a shared rate-limit/lockout store): the HA follow-up before SSO.
- **Database Layer:** Deploy the DB with replica nodes. Ensure write queries route to primary and read validation queries (when non-cached) route to read-replicas.
- **Ingress Restrictions:** Limit exposure of `icarus-auth-ms` and `icarus-admin-ms` internal endpoints. Only `/certs` and user authentication paths should be publicly reachable.

## 4. Local Kubernetes (Docker Desktop)
Prerequisites: Docker Desktop with Kubernetes enabled (Settings > Kubernetes; kind mode works), `kubectl`, `helm`.

```bash
scripts/k8s-local.sh up            # build the 4 images (tag :local) and helm install into namespace icarus
open http://localhost:4280         # UI; API under /api/{auth,admin,workflow}/*
scripts/k8s-local.sh status        # pods, services, PVCs
scripts/k8s-local.sh logs auth-ms  # follow one component
scripts/k8s-local.sh build auth-ms && scripts/k8s-local.sh deploy   # rebuild one image and roll it out
scripts/k8s-local.sh down          # uninstall; data (PVCs) and the signing-key Secret are kept
scripts/k8s-local.sh down --purge-data --dry-run   # show what a full wipe would delete
```

- The script only ever talks to the `docker-desktop` context and refuses EKS/stg/prd contexts.
- Images are not pushed anywhere. In kind mode Docker Desktop serves local images to the nodes through its registry mirror, so `values-local.yaml` uses `pullPolicy: Always` (not `Never`; and not `IfNotPresent`, because the reused `:local` tag would keep stale images).
- The frontend's nginx is the only entry point. It maps `/api/<service>/*` to `/api/v1/*` and returns 404 for `/internal/*`, the admin gateway and module registration.
- **First admin (Security WP4):** there is no default account. `values-local.yaml` sets `global.icarusEnv: dev`, so on an empty database auth-ms generates a password for `admin` and prints it once: `scripts/k8s-local.sh logs auth-ms | grep bootstrap`. Sign in, and the console sends you to Profile settings to set your own password (12+ characters); until then the account's tokens carry no roles. An older local database whose `admin` still uses `admin123` keeps working in dev, with a warning at startup.
- Self-registration is off. Set `ICARUS_ALLOW_SELF_REGISTRATION=true` via `authMs.extraEnv` to enable it.

## 5. Shared environment (EKS, planned)
Same chart, with: images in ECR (or GHCR), `ingress.enabled: true` with `className: alb` (AWS Load Balancer Controller) in front of the frontend Service, an EBS-backed StorageClass for the PVCs, and TLS. Security Phase 1 (WP1–WP7) is done; see the WP6 settings below.

First admin outside dev: leave `global.icarusEnv` empty and create the bootstrap Secret before installing, or auth-ms refuses to start:

```bash
kubectl --context <ctx> -n icarus create secret generic icarus-bootstrap-admin --from-literal=password='<12+ chars>'
helm upgrade --install icarus helm/icarus --set bootstrapAdmin.existingSecret=icarus-bootstrap-admin ...
```

WP6 settings for a shared environment:
- `global.trustedProxies`: the frontend (nginx) pod range only. Behind an ALB, nginx's `$remote_addr` is the ALB, so also give nginx `set_real_ip_from <VPC CIDR>` and `real_ip_header X-Forwarded-For` (not done yet), or every client shows as the ALB's IP and shares one rate-limit bucket.
- `global.corsOrigins`: leave empty while the console is same-origin; list exact origins only for other browser apps.
- LDAP must be `ldaps://` or StartTLS-capable; `ICARUS_LDAP_INSECURE_DEV` is for local testing only.
- Upgrading past WP6 deletes all refresh tokens once (they are now stored hashed): every user signs in again.
- Error responses carry a `request_id`; find the detail with `grep request_id=<id>` in that service's logs.

The admin must change that password at first login. auth-ms also refuses to start while `admin` still accepts `admin123`; to fix an existing database, supply the Secret and restart, which replaces the password and revokes that account's sessions.
