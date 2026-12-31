package handler

// Security WP6 (F12): CORS is an exact-origin allowlist, never "*".

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWP6_CORSAllowlist(t *testing.T) {
	t.Cleanup(func() { setCORSOrigins("") })
	s := &HandlerServer{}
	h := s.CORSMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	do := func(method, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/x", nil)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if method == http.MethodOptions {
			r.Header.Set("Access-Control-Request-Method", "POST")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}

	setCORSOrigins("")
	if rec := do("GET", "https://evil.example"); rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Code != 200 {
		t.Errorf("unset: want no CORS header and pass-through, got %q %d", rec.Header().Get("Access-Control-Allow-Origin"), rec.Code)
	}
	if rec := do("OPTIONS", "https://evil.example"); rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("unset preflight: want 403 without CORS headers, got %d %q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	setCORSOrigins("https://console.example, https://other.example/, *")
	rec := do("GET", "https://console.example")
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example" {
		t.Errorf("allowed origin: want echoed, got %q", got)
	}
	if rec.Header().Get("Vary") != "Origin" {
		t.Errorf("allowed origin: want Vary: Origin, got %q", rec.Header().Get("Vary"))
	}
	if got := do("GET", "https://other.example").Header().Get("Access-Control-Allow-Origin"); got != "https://other.example" {
		t.Errorf("trailing slash in config: want match, got %q", got)
	}
	if rec := do("OPTIONS", "https://console.example"); rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Methods") == "" {
		t.Errorf("allowed preflight: want 204 with methods, got %d", rec.Code)
	}
	for _, o := range []string{"https://evil.example", "https://console.example.evil", "null"} {
		if got := do("GET", o).Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("%s: want no CORS header (\"*\" in config must be ignored), got %q", o, got)
		}
		if rec := do("OPTIONS", o); rec.Code != http.StatusForbidden {
			t.Errorf("%s preflight: want 403, got %d", o, rec.Code)
		}
	}
	if got := do("GET", "").Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("no Origin: want no CORS header, got %q", got)
	}
}
