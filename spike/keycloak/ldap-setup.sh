#!/usr/bin/env bash
# Spike: deploy OpenLDAP, load user carol, and register it as an LDAP user-federation provider in realm icarus.
# Needs the Keycloak port-forward on :8180. Passwords are random and kept in $TMPDIR (never committed).
set -euo pipefail
k(){ kubectl --context docker-desktop -n keycloak-spike "$@"; }
cd "$(dirname "$0")"
[ -s "${TMPDIR:-/tmp}/spike-ldap-admin" ] || openssl rand -hex 8 > "${TMPDIR:-/tmp}/spike-ldap-admin"
[ -s "${TMPDIR:-/tmp}/spike-ldap-carol" ] || openssl rand -hex 8 > "${TMPDIR:-/tmp}/spike-ldap-carol"
LA=$(cat "${TMPDIR:-/tmp}/spike-ldap-admin"); LC=$(cat "${TMPDIR:-/tmp}/spike-ldap-carol")
k get secret ldap-admin >/dev/null 2>&1 || k create secret generic ldap-admin --from-literal=password="$LA"
k apply -f ldap.yaml >/dev/null; k rollout status deploy/ldap --timeout=120s
POD=$(k get pod -l app=ldap -o jsonpath='{.items[0].metadata.name}')
for i in $(seq 1 20); do k exec "$POD" -- ldapsearch -x -H ldap://localhost -b dc=icarus,dc=local -D cn=admin,dc=icarus,dc=local -w "$LA" -s base >/dev/null 2>&1 && break; sleep 3; done
if k exec "$POD" -- ldapsearch -x -H ldap://localhost -D cn=admin,dc=icarus,dc=local -w "$LA" -b dc=icarus,dc=local "(uid=carol)" dn | grep -q '^dn: uid=carol'; then
  echo "(carol already in LDAP)"
else
  k exec -i "$POD" -- ldapadd -x -H ldap://localhost -D cn=admin,dc=icarus,dc=local -w "$LA" <<LDIF
dn: ou=people,dc=icarus,dc=local
objectClass: organizationalUnit
ou: people

dn: uid=carol,ou=people,dc=icarus,dc=local
objectClass: inetOrgPerson
uid: carol
cn: Carol Spike
sn: Spike
givenName: Carol
mail: carol@acme.example
userPassword: $LC
LDIF
fi
# Register the federation provider
ADMIN_PW=$(kubectl --context docker-desktop -n keycloak-spike get secret icarus-keycloak-initial-admin -o jsonpath='{.data.password}' | base64 -d)
TOK=$(curl -sf -d grant_type=password -d client_id=admin-cli -d username=temp-admin --data-urlencode "password=$ADMIN_PW" http://localhost:8180/realms/master/protocol/openid-connect/token | jq -r .access_token)
REALM_ID=$(curl -sf -H "Authorization: Bearer $TOK" http://localhost:8180/admin/realms/icarus | jq -r .id)
body=$(jq -nc --arg pw "$LA" --arg rid "$REALM_ID" '{name:"spike-ldap",providerId:"ldap",providerType:"org.keycloak.storage.UserStorageProvider",parentId:$rid,config:{
  enabled:["true"],priority:["0"],editMode:["READ_ONLY"],vendor:["other"],connectionUrl:["ldap://ldap.keycloak-spike.svc:389"],
  usersDn:["ou=people,dc=icarus,dc=local"],usernameLDAPAttribute:["uid"],rdnLDAPAttribute:["uid"],uuidLDAPAttribute:["entryUUID"],
  userObjectClasses:["inetOrgPerson"],authType:["simple"],bindDn:["cn=admin,dc=icarus,dc=local"],bindCredential:[$pw],
  searchScope:["1"],importEnabled:["true"],syncRegistrations:["false"],fullSyncPeriod:["-1"],changedSyncPeriod:["-1"]}}')
printf 'federation: %s\n' "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOK" -H 'Content-Type: application/json' -d "$body" http://localhost:8180/admin/realms/icarus/components)"
