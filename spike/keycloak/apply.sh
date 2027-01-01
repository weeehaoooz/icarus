#!/usr/bin/env bash
# Spike: deploy Postgres + Keycloak into keycloak-spike (operator must already be installed). Secrets are generated here, never committed.
set -euo pipefail
k(){ kubectl --context docker-desktop "$@"; }
cd "$(dirname "$0")"
k -n keycloak-spike get secret keycloak-db >/dev/null 2>&1 || \
  k -n keycloak-spike create secret generic keycloak-db --from-literal=username=keycloak --from-literal=password="$(openssl rand -hex 16)"
k apply -f postgres.yaml
k -n keycloak-spike rollout status statefulset/keycloak-db --timeout=120s
k apply -f keycloak.yaml
echo "Admin login: k -n keycloak-spike get secret icarus-keycloak-initial-admin -o jsonpath='{.data.username}' | base64 -d (same for .password)"
