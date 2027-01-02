#!/bin/bash

# Trap SIGINT (Ctrl+C) and SIGTERM to kill all background jobs
trap 'kill 0' EXIT

echo "Starting Icarus Domain services..."

ROOT="$(cd "$(dirname "$0")" && pwd)"

# Service identities for service-to-service calls (Security WP2). Dev keys live in
# .service-keys/ (gitignored); auth-ms registers them, the others use their own.
KEYS="$ROOT/.service-keys"
mkdir -p "$KEYS" && chmod 700 "$KEYS"
for id in svc-admin-ms svc-workflow-ms; do
  [ -f "$KEYS/$id.pem" ] || openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEYS/$id.pem" 2>/dev/null
done

# Token issuer (Phase 2 WP3): all three services must agree on it. The console
# is served by ng serve on :4201, which proxies to the services.
export ICARUS_ISSUER="${ICARUS_ISSUER:-http://localhost:4201}"

# 1. Run Auth Service
echo "Starting Auth Service (icarus-auth-ms)..."
cd "$ROOT/backend/icarus-auth-ms" && ICARUS_ENV=dev ICARUS_SERVICE_KEYS_DIR="$KEYS" go run cmd/auth-server/main.go &

# 2. Run Admin Service
echo "Starting Admin Service (icarus-admin-ms)..."
cd "$ROOT/backend/icarus-admin-ms" && ICARUS_SERVICE_CLIENT_ID=svc-admin-ms ICARUS_SERVICE_KEY_FILE="$KEYS/svc-admin-ms.pem" go run cmd/admin-server/main.go &

# 3. Run Workflow Service
echo "Starting Workflow Service (icarus-workflow-ms)..."
cd "$ROOT/backend/icarus-workflow-ms" && ICARUS_SERVICE_CLIENT_ID=svc-workflow-ms ICARUS_SERVICE_KEY_FILE="$KEYS/svc-workflow-ms.pem" go run cmd/workflow-server/main.go &

# 4. Run Admin Frontend
echo "Starting Admin Frontend (icarus-frontend)..."
cd "$ROOT/frontend/icarus-frontend" && npm start &

# Wait for all background jobs to finish
wait

