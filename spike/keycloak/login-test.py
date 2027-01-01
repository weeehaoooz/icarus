#!/usr/bin/env python3
"""Spike: drive the Authorization Code + PKCE login as a user against the icarus realm and print the decoded access token.
Usage: login-test.py <user> <scope string>   e.g. login-test.py alice "openid organization:acme tenant-acme"
Needs the port-forward on :8180 and the password in $TMPDIR/spike-user-pass (or the file named by SPIKE_PASS_FILE)."""
import base64, hashlib, html, http.cookiejar, json, os, re, secrets, sys, urllib.parse, urllib.request
KC = "http://localhost:8180/realms/icarus/protocol/openid-connect"; CLIENT = "icarus-console"; REDIR = "http://localhost:4280/callback"
user, scope = sys.argv[1], sys.argv[2]
pw = open(os.environ.get("SPIKE_PASS_FILE") or os.path.join(os.environ.get("TMPDIR", "/tmp"), "spike-user-pass")).read().strip()
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedirect)
cookies = {}  # manual jar: Keycloak sets Secure cookies even over http://localhost, which browsers accept but cookiejar drops
def call(req):
    if cookies: req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
    try: r = op.open(req)
    except urllib.error.HTTPError as e: r = e
    for h in r.headers.get_all("Set-Cookie") or []:
        k, _, v = h.split(";")[0].partition("="); cookies[k.strip()] = v
    return r
ver = secrets.token_urlsafe(48); chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
state = secrets.token_urlsafe(8)
q = urllib.parse.urlencode(dict(client_id=CLIENT, response_type="code", redirect_uri=REDIR, scope=scope, state=state, code_challenge=chal, code_challenge_method="S256"))
page = call(urllib.request.Request(f"{KC}/auth?{q}")).read().decode()
# Username-first flow (passkeys enabled): step 1 posts the username, step 2 the password.
resp = None
for step in range(4):
    m = re.search(r'action="([^"]+)"', page)
    if not m: sys.exit("no form; page said: " + re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))[-300:])
    fields = {"username": user} if 'name="password"' not in page else {"password": pw}
    if 'name="username"' in page and 'name="password"' in page: fields = {"username": user, "password": pw}
    resp = call(urllib.request.Request(html.unescape(m.group(1)), urllib.parse.urlencode(fields).encode()))
    loc = resp.headers.get("Location", "")
    if loc.startswith(REDIR): break
    page = resp.read().decode()
else:
    sys.exit("never reached the client redirect; last page: " + re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))[-300:])
qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query); assert qs["state"][0] == state
tok = json.load(call(urllib.request.Request(f"{KC}/token", urllib.parse.urlencode(dict(grant_type="authorization_code", client_id=CLIENT, code=qs["code"][0], redirect_uri=REDIR, code_verifier=ver)).encode())))
seg = tok["access_token"].split(".")[1]; claims = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
print(json.dumps({k: claims.get(k) for k in ("iss", "sub", "aud", "typ", "azp", "scope", "organization", "resource_access", "realm_access", "exp", "iat")}, indent=1))
print("lifetime_s:", claims["exp"] - claims["iat"])
