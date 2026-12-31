package tests

// Security WP4 regression tests (findings F8, F9): no default admin, a bootstrap admin
// from env/Secret that must change its password, refusal to start on admin123 outside
// dev, and self-registration off by default.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"icarus-auth-ms/internal/bootstrap"
	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/repository"

	"golang.org/x/crypto/bcrypt"
)

const wp4Password = "correct-horse-battery-staple"

// newWP4Env is a server over an empty database: no admin is seeded.
func newWP4Env(t *testing.T) *wp1Env {
	t.Helper()
	dir := t.TempDir()
	privKey, pubKey, err := crypto.LoadOrGenerateKeys(dir)
	if err != nil {
		t.Fatalf("LoadOrGenerateKeys: %v", err)
	}
	db, err := repository.InitDB("sqlite", filepath.Join(dir, "wp4.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	repo := repository.NewSQLRepository(db, "sqlite")
	tokens := crypto.NewTokenManager(privKey, pubKey, "icarus-auth-ms")
	mux := http.NewServeMux()
	handler.NewHandlerServer(repo, tokens).RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return &wp1Env{ts: ts, repo: repo, tokens: tokens}
}

type logCapture struct{ lines []string }

func (l *logCapture) logf(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}
func (l *logCapture) all() string { return strings.Join(l.lines, "\n") }

func (e *wp1Env) login(t *testing.T, username, password string) (int, map[string]interface{}) {
	t.Helper()
	res := e.do(t, "POST", "/api/v1/login", "", map[string]string{"username": username, "password": password})
	var out map[string]interface{}
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestWP4_NoAdminOutsideDevRefusesToStart(t *testing.T) {
	e := newWP4Env(t)
	var log logCapture
	if err := bootstrap.Run(e.repo, bootstrap.Config{Username: "admin"}, log.logf); err == nil {
		t.Fatal("no admin and no bootstrap password outside dev: want error")
	}
	if code, _ := e.login(t, "admin", "admin123"); code == http.StatusOK {
		t.Fatal("admin/admin123 must not exist")
	}
}

func TestWP4_DevGeneratesPasswordThatMustBeChanged(t *testing.T) {
	e := newWP4Env(t)
	var log logCapture
	if err := bootstrap.Run(e.repo, bootstrap.Config{Dev: true, Username: "admin"}, log.logf); err != nil {
		t.Fatalf("dev bootstrap: %v", err)
	}
	m := regexp.MustCompile(`generated password (\S+)`).FindStringSubmatch(log.all())
	if m == nil {
		t.Fatalf("generated password not printed in dev: %q", log.all())
	}
	generated := m[1]
	if code, _ := e.login(t, "admin", "admin123"); code == http.StatusOK {
		t.Error("admin123 must not work")
	}

	code, out := e.login(t, "admin", generated)
	if code != http.StatusOK || out["must_change_password"] != true {
		t.Fatalf("first login: want 200 with must_change_password, got %d %v", code, out)
	}
	tok := out["access_token"].(string)
	claims, _ := e.tokens.VerifyToken(tok)
	if len(claims.Roles) != 0 {
		t.Errorf("token before password change must carry no roles, got %v", claims.Roles)
	}
	if res := e.do(t, "GET", "/api/v1/admin/users", tok, nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("admin route before password change: want 403, got %d", res.StatusCode)
	}
	if res := e.do(t, "POST", "/api/v1/token/scope", tok, map[string]string{"tenant_id": "system-tenant", "module_code": "icarus-auth-ms"}); res.StatusCode != http.StatusForbidden {
		t.Errorf("token/scope before password change: want 403, got %d", res.StatusCode)
	}
	// Refresh keeps the restriction.
	res := e.do(t, "POST", "/api/v1/refresh", "", map[string]string{"refresh_token": out["refresh_token"].(string)})
	var ref map[string]interface{}
	_ = json.NewDecoder(res.Body).Decode(&ref)
	if c, _ := e.tokens.VerifyToken(fmt.Sprint(ref["access_token"])); c == nil || len(c.Roles) != 0 || ref["must_change_password"] != true {
		t.Errorf("refresh before password change must stay restricted: %v", ref)
	}

	if res := e.do(t, "PUT", "/api/v1/me/password", tok, map[string]string{"old_password": generated, "new_password": generated}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("reusing the bootstrap password: want 400, got %d", res.StatusCode)
	}
	if res := e.do(t, "PUT", "/api/v1/me/password", tok, map[string]string{"old_password": generated, "new_password": wp4Password}); res.StatusCode != http.StatusOK {
		t.Fatalf("change password: want 200, got %d", res.StatusCode)
	}
	code, out = e.login(t, "admin", wp4Password)
	if code != http.StatusOK || out["must_change_password"] != nil {
		t.Fatalf("login after change: got %d %v", code, out)
	}
	if res := e.do(t, "GET", "/api/v1/admin/users", out["access_token"].(string), nil); res.StatusCode != http.StatusOK {
		t.Errorf("admin route after password change: want 200, got %d", res.StatusCode)
	}
}

func TestWP4_SuppliedPasswordIsNeverLogged(t *testing.T) {
	e := newWP4Env(t)
	var log logCapture
	if err := bootstrap.Run(e.repo, bootstrap.Config{Username: "root", Password: wp4Password}, log.logf); err != nil {
		t.Fatalf("bootstrap with password: %v", err)
	}
	if strings.Contains(log.all(), wp4Password) {
		t.Errorf("supplied password appears in the log: %q", log.all())
	}
	code, out := e.login(t, "root", wp4Password)
	if code != http.StatusOK || out["must_change_password"] != true {
		t.Errorf("bootstrapped admin: want 200 with must_change_password, got %d %v", code, out)
	}
	// A second start with no password is fine: an admin exists.
	if err := bootstrap.Run(e.repo, bootstrap.Config{Username: "admin"}, log.logf); err != nil {
		t.Errorf("restart with an existing platform admin: %v", err)
	}
	if _, err := e.repo.GetUserByUsername("admin"); err == nil {
		t.Error("no second admin should be created")
	}
}

func TestWP4_WeakBootstrapPasswordRejected(t *testing.T) {
	e := newWP4Env(t)
	for _, pw := range []string{"short", "admin123"} {
		if err := bootstrap.Run(e.repo, bootstrap.Config{Dev: true, Username: "admin", Password: pw}, (&logCapture{}).logf); err == nil {
			t.Errorf("bootstrap password %q: want error", pw)
		}
	}
}

func TestWP4_LegacyDefaultPassword(t *testing.T) {
	e := newWP4Env(t)
	if err := seedTestAdmin(e.repo); err != nil { // the old seed: admin / admin123
		t.Fatal(err)
	}
	var log logCapture
	if err := bootstrap.Run(e.repo, bootstrap.Config{Username: "admin"}, log.logf); err == nil {
		t.Error("admin123 outside dev: want refusal to start")
	}
	if err := bootstrap.Run(e.repo, bootstrap.Config{Dev: true, Username: "admin"}, log.logf); err != nil || !strings.Contains(log.all(), "WARNING") {
		t.Errorf("admin123 in dev: want a warning and no error, got err=%v log=%q", err, log.all())
	}

	// An existing session is revoked by the reset.
	_, out := e.login(t, "admin", "admin123")
	oldRefresh := out["refresh_token"].(string)
	if err := bootstrap.Run(e.repo, bootstrap.Config{Username: "admin", Password: wp4Password}, log.logf); err != nil {
		t.Fatalf("reset with supplied password: %v", err)
	}
	if code, _ := e.login(t, "admin", "admin123"); code == http.StatusOK {
		t.Error("admin123 still works after reset")
	}
	if code, out := e.login(t, "admin", wp4Password); code != http.StatusOK || out["must_change_password"] != true {
		t.Errorf("after reset: want 200 with must_change_password, got %d %v", code, out)
	}
	if res := e.do(t, "POST", "/api/v1/refresh", "", map[string]string{"refresh_token": oldRefresh}); res.StatusCode == http.StatusOK {
		t.Error("refresh token from before the reset still works")
	}
	// Now the account has its own password: a later start leaves it alone.
	if err := bootstrap.Run(e.repo, bootstrap.Config{Username: "admin", Password: "another-long-password"}, log.logf); err != nil {
		t.Fatal(err)
	}
	u, _ := e.repo.GetUserByUsername("admin")
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(wp4Password)) != nil {
		t.Error("a supplied bootstrap password must not overwrite a non-default password")
	}
}

func TestWP4_ConfigFromEnv(t *testing.T) {
	f := filepath.Join(t.TempDir(), "pw")
	_ = os.WriteFile(f, []byte(wp4Password+"\n"), 0o600)
	t.Setenv("ICARUS_ENV", "")
	t.Setenv("ICARUS_BOOTSTRAP_ADMIN_USERNAME", "")
	t.Setenv("ICARUS_BOOTSTRAP_ADMIN_PASSWORD", "")
	t.Setenv("ICARUS_BOOTSTRAP_ADMIN_PASSWORD_FILE", f)
	cfg, err := bootstrap.ConfigFromEnv()
	if err != nil || cfg.Password != wp4Password || cfg.Username != "admin" || cfg.Dev {
		t.Errorf("from file: cfg=%+v err=%v", cfg, err)
	}
	t.Setenv("ICARUS_BOOTSTRAP_ADMIN_PASSWORD", wp4Password)
	if _, err := bootstrap.ConfigFromEnv(); err == nil {
		t.Error("both _PASSWORD and _PASSWORD_FILE: want error")
	}
}

func TestWP4_SelfRegistrationOffByDefault(t *testing.T) {
	e := newWP4Env(t)
	body := map[string]string{"username": "eve", "password": wp4Password}
	if res := e.do(t, "POST", "/api/v1/register", "", body); res.StatusCode != http.StatusForbidden {
		t.Errorf("register with self-registration off: want 403, got %d", res.StatusCode)
	}

	// When enabled, it is rate-limited per IP like login.
	srv := handler.NewHandlerServer(e.repo, e.tokens)
	srv.AllowSelfRegistration = true
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	limited := false
	for i := 0; i < 15 && !limited; i++ {
		e2 := &wp1Env{ts: ts}
		res := e2.do(t, "POST", "/api/v1/register", "", map[string]string{"username": fmt.Sprintf("u%d", i), "password": wp4Password})
		limited = res.StatusCode == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("15 registrations from one IP in a minute: want 429")
	}
}
