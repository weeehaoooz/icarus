#!/usr/bin/env bash
# Spike: require a second factor in realm icarus. Idempotent. Needs the port-forward on :8180.
# Browser logins: password logins must also pass TOTP (users without it are made to enrol); passkey logins skip TOTP.
# Password grant: switched off on admin-cli, which would otherwise issue tokens for a password alone.
# Undo: set the realm's browserFlow back to "browser" and re-enable direct access grants on admin-cli.
set -euo pipefail
KC=${KC:-http://localhost:8180}; R=$KC/admin/realms/icarus; FLOW=browser-mfa
PW=$(kubectl --context docker-desktop -n keycloak-spike get secret icarus-keycloak-initial-admin -o jsonpath='{.data.password}' | base64 -d)
TOK=$(curl -sf -d grant_type=password -d client_id=admin-cli -d username=temp-admin --data-urlencode "password=$PW" $KC/realms/master/protocol/openid-connect/token | jq -r .access_token)
api(){ curl -sf -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' "$@"; }

api $R/authentication/flows | jq -e --arg f $FLOW 'any(.[]; .alias==$f)' >/dev/null \
  || api -X POST $R/authentication/flows/browser/copy -d "$(jq -nc --arg f $FLOW '{newName:$f}')"

# Inside "Conditional 2FA" only: drop "user configured" (it skips users with no factor), require the OTP form.
# "Condition - credential" stays, so a passkey login is not asked for TOTP as well.
api $R/authentication/flows/$FLOW/executions | jq -c '
  . as $a | (map(.displayName|endswith("Conditional 2FA")) | index(true)) as $i
  | if $i == null then error("2FA subflow not found") else . end
  | $a[$i].level as $l | [$a[$i+1:][]] | reduce .[] as $e ({done:false,out:[]};
      if .done or $e.level <= $l then .done=true else .out += [$e] end) | .out[]
  | if .providerId=="conditional-user-configured" then .requirement="DISABLED"
    elif .providerId=="auth-otp-form" then .requirement="REQUIRED" else empty end' \
| while read -r e; do api -X PUT $R/authentication/flows/$FLOW/executions -d "$e" >/dev/null; done

api $R | jq -c --arg f $FLOW '.browserFlow=$f' | api -X PUT $R -d @-
CLI=$(api "$R/clients?clientId=admin-cli" | jq -r '.[0].id')
api $R/clients/$CLI | jq -c '.directAccessGrantsEnabled=false' | api -X PUT $R/clients/$CLI -d @-

echo "browser flow: $(api $R | jq -r .browserFlow)"
api $R/authentication/flows/$FLOW/executions | jq -r '.[]|"\("  " * .level)\(.displayName): \(.requirement)"'
echo "admin-cli password grant: $(api $R/clients/$CLI | jq .directAccessGrantsEnabled)"
