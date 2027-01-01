#!/usr/bin/env bash
# Spike: create realm "icarus" with Organizations as tenants, one client per module, a console client (code + PKCE) and test users.
# Needs a port-forward: kubectl --context docker-desktop -n keycloak-spike port-forward svc/icarus-keycloak-service 8180:8080
# Test-user password is random per run and written to $TMPDIR/spike-user-pass (never committed).
set -euo pipefail
KC=${KC:-http://localhost:8180}; R=$KC/admin/realms/icarus
ADMIN_PW=$(kubectl --context docker-desktop -n keycloak-spike get secret icarus-keycloak-initial-admin -o jsonpath='{.data.password}' | base64 -d)
PASS_FILE=${TMPDIR:-/tmp}/spike-user-pass
[ -s "$PASS_FILE" ] || openssl rand -hex 8 > "$PASS_FILE"; UPW=$(cat "$PASS_FILE")
TOK=$(curl -sf -d grant_type=password -d client_id=admin-cli -d username=temp-admin --data-urlencode "password=$ADMIN_PW" $KC/realms/master/protocol/openid-connect/token | jq -r .access_token)
api(){ local m=$1 p=$2; shift 2; curl -s -o /dev/null -w '%{http_code}' -X "$m" -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' "$KC/admin/realms$p" "$@"; }
get(){ curl -sf -H "Authorization: Bearer $TOK" "$KC/admin/realms$1"; }

say(){ printf '%s: %s\n' "$1" "$2"; }   # status codes: 201 created, 409 already exists

say realm "$(api POST '' -d "$(jq -nc '{realm:"icarus",enabled:true,organizationsEnabled:true,accessTokenLifespan:300}')")"

# Organizations = tenants
for o in acme globex; do
  say "org $o" "$(api POST /icarus/organizations -d "$(jq -nc --arg o $o '{name:$o,alias:$o,domains:[{name:($o+".example")}]}')")"
done

# One client per module; roles are client roles (the module prefix is the client itself)
for m in icarus-auth-ms icarus-workflow-ms; do
  say "client $m" "$(api POST /icarus/clients -d "$(jq -nc --arg m $m '{clientId:$m,bearerOnly:true,protocol:"openid-connect"}')")"
  cid=$(get "/icarus/clients?clientId=$m" | jq -r '.[0].id')
  for role in admin viewer; do
    say "  role $m:$role" "$(api POST /icarus/clients/$cid/roles -d "$(jq -nc --arg r $role '{name:$r}')")"
  done
done

# Console: public client, code + PKCE S256, no other flows
say "client icarus-console" "$(api POST /icarus/clients -d "$(jq -nc '{clientId:"icarus-console",publicClient:true,standardFlowEnabled:true,directAccessGrantsEnabled:false,implicitFlowEnabled:false,redirectUris:["http://localhost:4280/*"],webOrigins:["http://localhost:4280"],attributes:{"pkce.code.challenge.method":"S256"}}')")"

# Users
mkuser(){ say "user $1" "$(api POST /icarus/users -d "$(jq -nc --arg u $1 --arg p "$UPW" '{username:$u,email:($u+"@acme.example"),enabled:true,emailVerified:true,firstName:$u,lastName:"Spike",credentials:[{type:"password",value:$p,temporary:false}]}')")"; }
mkuser alice; mkuser bob

# --- Tenant membership and tenant-scoped roles ---
id_of(){ get "$1" | jq -r '.[0].id'; }
uid(){ id_of "/icarus/users?username=$1&exact=true"; }
oid(){ id_of "/icarus/organizations?search=$1&exact=true"; }
member(){ say "member $1 -> $2" "$(api POST /icarus/organizations/$(oid $2)/members -d "\"$(uid $1)\"")"; }
member alice acme; member alice globex; member bob acme

# Roles are client roles on the module client, prefixed by tenant alias: acme:admin. One client scope per tenant restricts which are mapped.
CID=$(id_of "/icarus/clients?clientId=icarus-auth-ms"); CON=$(id_of "/icarus/clients?clientId=icarus-console")
api PUT /icarus/clients/$CON -d "$(jq -nc '{fullScopeAllowed:false}')" >/dev/null
for t in acme globex; do
  for role in admin viewer; do say "  role $t:$role" "$(api POST /icarus/clients/$CID/roles -d "$(jq -nc --arg r $t:$role '{name:$r}')")"; done
  say "scope tenant-$t" "$(api POST /icarus/client-scopes -d "$(jq -nc --arg t tenant-$t '{name:$t,protocol:"openid-connect",attributes:{"include.in.token.scope":"true"}}')")"
  SID=$(id_of "/icarus/client-scopes?search=tenant-$t" ); SID=$(get /icarus/client-scopes | jq -r --arg n tenant-$t '.[]|select(.name==$n).id')
  roles=$(get /icarus/clients/$CID/roles | jq -c --arg t $t '[.[]|select(.name|startswith($t+":"))]')
  say "  scope-map tenant-$t" "$(api POST /icarus/client-scopes/$SID/scope-mappings/clients/$CID -d "$roles")"
  say "  optional on console" "$(api PUT /icarus/clients/$CON/optional-client-scopes/$SID)"
done
grant(){ local r=$(get /icarus/clients/$CID/roles/$2 | jq -c '[.]'); say "grant $1 $2" "$(api POST /icarus/users/$(uid $1)/role-mappings/clients/$CID -d "$r")"; }
grant alice acme:admin; grant alice globex:viewer; grant bob acme:viewer

# --- Adapter service account (what Icarus uses to call the Admin API; least privilege for this spike) ---
say "client icarus-adapter" "$(api POST /icarus/clients -d "$(jq -nc '{clientId:"icarus-adapter",publicClient:false,serviceAccountsEnabled:true,standardFlowEnabled:false,directAccessGrantsEnabled:false,clientAuthenticatorType:"client-secret"}')")"
AD=$(id_of "/icarus/clients?clientId=icarus-adapter")
get /icarus/clients/$AD/client-secret | jq -r .value > "${TMPDIR:-/tmp}/spike-adapter-secret"
SA=$(get /icarus/clients/$AD/service-account-user | jq -r .id); RM=$(id_of "/icarus/clients?clientId=realm-management")
want=$(get /icarus/clients/$RM/roles | jq -c '[.[]|select(.name|IN("manage-users","query-users","view-users","manage-clients","query-clients","view-clients","manage-realm","view-realm"))]')
say "adapter roles" "$(api POST /icarus/users/$SA/role-mappings/clients/$RM -d "$want")"
# Keycloak >= 26.8.2 enforces an audience check on the Admin API: service accounts need the kc-admin-api scope (aud claim).
KS=$(get /icarus/client-scopes | jq -r '.[]|select(.name=="kc-admin-api").id')
say "adapter kc-admin-api scope" "$(api PUT /icarus/clients/$AD/default-client-scopes/$KS)"
echo "adapter secret: ${TMPDIR:-/tmp}/spike-adapter-secret"
echo done
