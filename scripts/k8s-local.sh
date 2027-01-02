#!/usr/bin/env bash
# Build the Icarus images and run the Helm chart on Docker Desktop's local Kubernetes.
#
# Every kubectl/helm call is pinned to the docker-desktop context, never the current
# one, so this script cannot touch a remote (e.g. EKS) cluster by accident.
set -euo pipefail

KUBE_CONTEXT="${ICARUS_KUBE_CONTEXT:-docker-desktop}"
DOCKER_CONTEXT_NAME="${ICARUS_DOCKER_CONTEXT:-desktop-linux}"
NAMESPACE="${ICARUS_NAMESPACE:-icarus}"
RELEASE="icarus"
TAG="local"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHART="$ROOT/helm/icarus"
SERVICES=(auth-ms admin-ms workflow-ms)
DRY_RUN=0

usage() {
  cat <<EOF
Usage: scripts/k8s-local.sh <command> [options]

Commands:
  check              verify Docker Desktop and its Kubernetes context are ready
  build [name...]    build images (auth-ms admin-ms workflow-ms frontend; default all)
  deploy             helm upgrade --install with values-local.yaml
  up                 build + deploy + wait until ready
  status             pods, services and PVCs
  logs <name>        follow logs of one component (auth-ms, admin-ms, workflow-ms, frontend)
  url                print the UI address
  down [--purge-data] [--dry-run]
                     uninstall the release; --purge-data also deletes the PVCs
                     (databases) and the chart's Secrets (signing key, service keys)

Environment: ICARUS_KUBE_CONTEXT (docker-desktop), ICARUS_DOCKER_CONTEXT (desktop-linux),
             ICARUS_NAMESPACE (icarus)
EOF
}

die() { echo "error: $*" >&2; exit 1; }
run() { if (( DRY_RUN )); then echo "[dry-run] $*"; else "$@"; fi; }
k() { kubectl --context "$KUBE_CONTEXT" "$@"; }
h() { helm --kube-context "$KUBE_CONTEXT" "$@"; }
d() { docker --context "$DOCKER_CONTEXT_NAME" "$@"; }

check() {
  case "$KUBE_CONTEXT" in
    *arn:aws*|*eks*|*prd*|*prod*|*stg*) die "refusing to use context '$KUBE_CONTEXT': this script is for local clusters only" ;;
  esac
  kubectl config get-contexts -o name | grep -qx "$KUBE_CONTEXT" \
    || die "kube context '$KUBE_CONTEXT' not found. Enable Kubernetes in Docker Desktop (Settings > Kubernetes)."
  d info >/dev/null 2>&1 || die "Docker context '$DOCKER_CONTEXT_NAME' is not reachable. Is Docker Desktop running?"
  k get nodes >/dev/null 2>&1 || die "cluster '$KUBE_CONTEXT' is not reachable yet (still starting?)"
  echo "ok: docker=$DOCKER_CONTEXT_NAME kube=$KUBE_CONTEXT namespace=$NAMESPACE"
}

build_one() {
  local name="$1" dir file
  case "$name" in
    # Backends build from backend/ so the image can include icarus-common.
    auth-ms|admin-ms|workflow-ms) dir="$ROOT/backend"; file="$dir/icarus-$name/Dockerfile" ;;
    frontend) dir="$ROOT/frontend/icarus-frontend"; file="$dir/Dockerfile" ;;
    *) die "unknown component '$name'" ;;
  esac
  echo "==> building icarus-$name:$TAG"
  run d build -f "$file" -t "icarus-$name:$TAG" "$dir"
}

build() {
  local names=("$@")
  (( ${#names[@]} )) || names=("${SERVICES[@]}" frontend)
  for n in "${names[@]}"; do build_one "$n"; done
}

deploy() {
  echo "==> helm upgrade --install $RELEASE (namespace $NAMESPACE)"
  run h upgrade --install "$RELEASE" "$CHART" \
    --namespace "$NAMESPACE" --create-namespace \
    -f "$CHART/values-local.yaml"
  # Images are re-tagged "local" on every build, so restart to pick them up.
  run k -n "$NAMESPACE" rollout restart deployment -l "app.kubernetes.io/instance=$RELEASE"
}

wait_ready() {
  echo "==> waiting for deployments"
  for n in "${SERVICES[@]}" frontend; do
    k -n "$NAMESPACE" rollout status "deployment/$RELEASE-$n" --timeout=180s
  done
}

url() { echo "Icarus UI: http://localhost:$(k -n "$NAMESPACE" get svc "$RELEASE-frontend" -o jsonpath='{.spec.ports[0].port}')"; }

status() {
  k -n "$NAMESPACE" get pods,svc,pvc -l "app.kubernetes.io/instance=$RELEASE" -o wide 2>/dev/null \
    || k -n "$NAMESPACE" get pods,svc,pvc
}

down() {
  local purge=0
  for a in "$@"; do
    case "$a" in
      --purge-data) purge=1 ;;
      --dry-run) DRY_RUN=1 ;;
      *) die "unknown option '$a'" ;;
    esac
  done
  run h uninstall "$RELEASE" --namespace "$NAMESPACE" || true
  if (( purge )); then
    echo "==> deleting PVCs (databases) and chart Secrets (signing key, service keys) in namespace $NAMESPACE"
    run k -n "$NAMESPACE" delete pvc -l "app.kubernetes.io/instance=$RELEASE"
    run k -n "$NAMESPACE" delete secret -l "app.kubernetes.io/instance=$RELEASE"
  else
    echo "PVCs and key Secrets kept (data and signing key survive). Use --purge-data to delete them."
  fi
}

cmd="${1:-}"; shift || true
case "$cmd" in
  check) check ;;
  build) check; build "$@" ;;
  deploy) check; deploy ;;
  up) check; build; deploy; wait_ready; url ;;
  status) check; status ;;
  logs) check; [[ -n "${1:-}" ]] || die "logs needs a component name"; k -n "$NAMESPACE" logs -f "deployment/$RELEASE-$1" ;;
  url) check; url ;;
  down) check; down "$@" ;;
  -h|--help|help|"") usage ;;
  *) usage; exit 1 ;;
esac
