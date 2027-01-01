#!/usr/bin/env bash
# Select the Coras Labs login theme on realm icarus. Needs the port-forward on :8180.
set -euo pipefail
KC=${KC:-http://localhost:8180}
PW=$(kubectl --context docker-desktop -n keycloak-spike get secret icarus-keycloak-initial-admin -o jsonpath='{.data.password}' | base64 -d)
TOK=$(curl -sf -d grant_type=password -d client_id=admin-cli -d username=temp-admin --data-urlencode "password=$PW" $KC/realms/master/protocol/openid-connect/token | jq -r .access_token)
curl -sf -H "Authorization: Bearer $TOK" $KC/admin/realms/icarus | jq -c '.loginTheme="coras-labs"|.displayName="Coras Labs"|.displayNameHtml="Coras Labs"' \
  | curl -sf -X PUT -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d @- $KC/admin/realms/icarus
echo "login theme: $(curl -sf -H "Authorization: Bearer $TOK" $KC/admin/realms/icarus | jq -r .loginTheme)"
