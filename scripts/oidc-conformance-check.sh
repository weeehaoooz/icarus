#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: oidc-conformance-check.sh [local|suite] [--dry-run]

Runs OIDC / OAuth 2.0 conformance verification for Icarus.

Modes:
  local       (default) Run Go OIDC protocol, PKCE, RFC 7523/7662/8693/9068/9700,
              MFA, WebAuthn, and BFF tests across icarus-auth-ms and icarus-admin-ms.
  suite       Launch the official OpenID Foundation Conformance Suite server container
              (registry.gitlab.com/openid/conformance-suite/server) for live Basic/Config
              OP conformance testing against ICARUS_ISSUER.

Options:
  --dry-run   Print commands without executing (suite mode).
  -h, --help  Show this help message and exit.
EOF
}

MODE="local"
DRY_RUN=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    local|suite)
      MODE="$1"
      shift
      ;;
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ "${MODE}" == "local" ]]; then
  echo "=== Running local OIDC/OAuth conformance test suite ==="
  (
    cd "${REPO_ROOT}/backend/icarus-auth-ms"
    go test -v ./tests -run 'TestPhase2WP6|TestPhase3|TestPhase4|TestPhase5|TestRFC'
  )
  (
    cd "${REPO_ROOT}/backend/icarus-admin-ms"
    go test -v ./internal/bff
  )
  echo "=== Local OIDC/OAuth conformance checks passed ==="
  exit 0
fi

# suite mode
ISSUER="${ICARUS_ISSUER:-http://host.docker.internal:8080}"
IMAGE="${OIDF_CONFORMANCE_IMAGE:-registry.gitlab.com/openid/conformance-suite/server:latest}"
PORT="${OIDF_CONFORMANCE_PORT:-8443}"

CMD=(docker run --rm -p "${PORT}:8443" -e "OIDC_ISSUER=${ISSUER}" "${IMAGE}")

echo "OpenID Foundation Conformance Suite"
echo "  Issuer: ${ISSUER}"
echo "  UI:     https://localhost:${PORT}"
echo "  Image:  ${IMAGE}"
echo "  Cmd:    ${CMD[*]}"

if [[ "${DRY_RUN}" == "true" ]]; then
  exit 0
fi

exec "${CMD[@]}"
