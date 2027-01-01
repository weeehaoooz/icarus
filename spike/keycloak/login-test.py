#!/usr/bin/env python3
"""Spike: drive the Authorization Code + PKCE login as a user against the icarus realm and print the decoded access token.
Usage: login-test.py <user> <scope string>   e.g. login-test.py alice "openid organization:acme tenant-acme"
Needs the port-forward on :8180 and the password in $TMPDIR/spike-user-pass (or the file named by SPIKE_PASS_FILE).
MFA (mfa-enforce.sh): enrols TOTP on a test user's first login and keeps the secret in $TMPDIR/spike-totp-<user>."""
import base64, hashlib, hmac, html, http.cookiejar, json, os, re, secrets, struct, sys, time, urllib.parse, urllib.request
KC = "http://localhost:8180/realms/icarus/protocol/openid-connect"; CLIENT = "icarus-console"; REDIR = "http://localhost:4280/callback"
user, scope = sys.argv[1], sys.argv[2]
pw = open(os.environ.get("SPIKE_PASS_FILE") or os.path.join(os.environ.get("TMPDIR", "/tmp"), "spike-user-pass")).read().strip()
totp_file = os.path.join(os.environ.get("TMPDIR", "/tmp"), f"spike-totp-{user}")
def totp(secret):  # Keycloak defaults: HMAC-SHA1, 6 digits, 30 s
    d = hmac.new(secret.encode(), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest(); o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o+4])[0] & 0x7fffffff) % 1000000:06d}"
def as_form(page):
    """A Keycloakify theme draws forms in the browser; rebuild the fields this script reads from window.kcContext."""
    pid = re.search(r'"pageId": "([^"]+)"', page)
    if not pid: return page
    pid = pid.group(1); get = lambda k: (re.search(r'"%s": "((?:[^"\\]|\\.)*)"' % k, page) or [None, ""])[1].replace("\\/", "/")
    out = f'<form action="{html.escape(get("loginAction"))}">'
    if pid == "login-config-totp": out += f'<input name="totpSecret" value="{html.escape(get("totpSecret"))}">'
    elif pid == "login-otp": out += '<input name="otp">'
    elif pid == "login-password": out += '<input name="password">'
    elif pid == "login-username": out += '<input name="username">'
    elif pid == "login": out += '<input name="username"><input name="password">'
    else: sys.exit("unhandled themed page: " + pid)
    return out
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
for step in range(6):
    page = as_form(page)
    m = re.search(r'action="([^"]+)"', page)
    if not m: sys.exit("no form; page said: " + re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))[-300:])
    secret = re.search(r'name="totpSecret" value="([^"]+)"', page)
    if secret:  # forced enrolment
        secret = html.unescape(secret.group(1))
        with os.fdopen(os.open(totp_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: f.write(secret)
        print("mfa: forced to enrol TOTP", file=sys.stderr)
        fields = {"totp": totp(secret), "totpSecret": secret, "userLabel": "login-test"}
    elif 'name="otp"' in page:
        if not os.path.exists(totp_file): sys.exit("mfa: asked for a TOTP code and no stored secret for " + user)
        print("mfa: asked for TOTP code", file=sys.stderr)
        time.sleep(30 - time.time() % 30 + 1)  # a code cannot be reused, so take a fresh one
        fields = {"otp": os.environ.get("SPIKE_OTP") or totp(open(totp_file).read())}
    else:
        fields = {"username": user} if 'name="password"' not in page else {"password": pw}
        if 'name="username"' in page and 'name="password"' in page: fields = {"username": user, "password": pw}
    resp = call(urllib.request.Request(html.unescape(m.group(1)), urllib.parse.urlencode(fields).encode()))
    loc = resp.headers.get("Location", "")
    if loc.startswith(REDIR): break
    # follow Keycloak's own redirects (required actions) before reading the next form
    while loc:
        resp = call(urllib.request.Request(loc)); loc = resp.headers.get("Location", "")
        if loc.startswith(REDIR): break
    if loc.startswith(REDIR): break
    page = resp.read().decode()
else:
    sys.exit("never reached the client redirect; last page: " + re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page))[-300:])
qs = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query); assert qs["state"][0] == state
tok = json.load(call(urllib.request.Request(f"{KC}/token", urllib.parse.urlencode(dict(grant_type="authorization_code", client_id=CLIENT, code=qs["code"][0], redirect_uri=REDIR, code_verifier=ver)).encode())))
seg = tok["access_token"].split(".")[1]; claims = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
print(json.dumps({k: claims.get(k) for k in ("iss", "sub", "aud", "typ", "azp", "scope", "organization", "resource_access", "realm_access", "exp", "iat")}, indent=1))
print("lifetime_s:", claims["exp"] - claims["iat"])
