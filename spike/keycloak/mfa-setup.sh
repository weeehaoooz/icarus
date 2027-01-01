#!/usr/bin/env bash
# Spike: prepare the passkey + TOTP browser check. Creates user "dave" (password in $TMPDIR/spike-dave-pass) who must enrol
# an authenticator app (TOTP) and a passkey on first login; enables login events so the result can be read back.
# Needs the port-forward on :8180. The WebAuthn/TOTP steps themselves need a real browser.
set -euo pipefail
KC=${KC:-http://localhost:8180}
PW=$(kubectl --context docker-desktop -n keycloak-spike get secret icarus-keycloak-initial-admin -o jsonpath='{.data.password}' | base64 -d)
TOK=$(curl -sf -d grant_type=password -d client_id=admin-cli -d username=temp-admin --data-urlencode "password=$PW" $KC/realms/master/protocol/openid-connect/token | jq -r .access_token)
H="Authorization: Bearer $TOK"; R=$KC/admin/realms/icarus
F=${TMPDIR:-/tmp}/spike-dave-pass; [ -s "$F" ] || openssl rand -hex 8 > "$F"
# Realm: login events on; passkeys (passwordless WebAuthn) require user verification
curl -sf -H "$H" $R | jq '.eventsEnabled=true|.eventsExpiration=86400|.enabledEventTypes=["LOGIN","LOGIN_ERROR","UPDATE_TOTP","UPDATE_CREDENTIAL","CUSTOM_REQUIRED_ACTION"]
  |.webAuthnPolicyPasswordlessPasskeysEnabled=true|.webAuthnPolicyPasswordlessUserVerificationRequirement="required"|.webAuthnPolicyPasswordlessRpEntityName="Icarus"' \
  | curl -s -o /dev/null -w 'realm policy: %{http_code}\n' -X PUT -H "$H" -H 'Content-Type: application/json' -d @- $R
body=$(jq -nc --rawfile p "$F" '{username:"dave",email:"dave@acme.example",enabled:true,emailVerified:true,firstName:"Dave",lastName:"Spike",
  credentials:[{type:"password",value:($p|rtrimstr("\n")),temporary:false}],requiredActions:["CONFIGURE_TOTP","webauthn-register-passwordless"]}')
echo "user dave: $(curl -s -o /dev/null -w '%{http_code}' -X POST -H "$H" -H 'Content-Type: application/json' -d "$body" $R/users) (201 created, 409 exists)"
