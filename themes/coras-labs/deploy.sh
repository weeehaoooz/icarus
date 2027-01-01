#!/usr/bin/env bash
# Build the themed Keycloak image, roll it out to the spike and select the theme on realm icarus.
# Usage: ./deploy.sh [tag]   (default: a timestamp, so the Operator always sees a new image)
# Undo: kubectl ... patch keycloak icarus-keycloak --type=json -p '[{"op":"remove","path":"/spec/image"}]' and set loginTheme to "".
set -euo pipefail
cd "$(dirname "$0")"
IMAGE=coras-keycloak:${1:-$(date +%Y%m%d%H%M%S)}
k(){ kubectl --context docker-desktop -n keycloak-spike "$@"; }
docker build -t "$IMAGE" .
# The node cannot pull a locally built image: load it into the node and stop the pod from always pulling.
docker save "$IMAGE" | docker exec -i desktop-control-plane ctr -n k8s.io images import -
k patch keycloak icarus-keycloak --type=merge -p "{\"spec\":{\"image\":\"$IMAGE\",\"startOptimized\":false,\"unsupported\":{\"podTemplate\":{\"spec\":{\"containers\":[{\"imagePullPolicy\":\"IfNotPresent\"}]}}}}}"
for _ in $(seq 1 60); do [ "$(k get pod icarus-keycloak-0 -o jsonpath='{.spec.containers[0].image}' 2>/dev/null)" = "$IMAGE" ] && break; sleep 3; done
k wait --for=condition=Ready pod/icarus-keycloak-0 --timeout=400s
echo "Restart the port-forward, then run ./select-theme.sh"
