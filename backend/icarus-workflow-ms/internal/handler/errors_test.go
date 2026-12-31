package handler

// Security WP6 (F12): internal errors never reach the client, and every
// response carries a server-generated X-Request-ID.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"icarus-workflow-ms/internal/crypto"
	"icarus-workflow-ms/internal/repository"
)

func TestWP6_GenericErrorsWithRequestID(t *testing.T) {
	db, err := repository.InitDB(filepath.Join(t.TempDir(), "wf.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := NewHandlerServer(repository.NewSQLRepository(db), nil, "")
	db.Close() // force every repository call to fail

	claims := &crypto.CustomClaims{Type: "user"}
	claims.Subject = "alice"
	h := s.LoggerMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ListCartsHandler(w, r.WithContext(context.WithValue(r.Context(), claimsKey, claims)))
	}))
	req := httptest.NewRequest("GET", "/api/v1/access/carts", nil)
	req.Header.Set("X-Request-ID", "client-chosen")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("want 500, got %d", rec.Code)
	}
	id := rec.Header().Get("X-Request-ID")
	if len(id) != 32 || id == "client-chosen" {
		t.Errorf("want a fresh 32-hex X-Request-ID, got %q", id)
	}
	body := rec.Body.String()
	if strings.Contains(body, "closed") || strings.Contains(body, "sql") {
		t.Errorf("response leaks the internal error: %s", body)
	}
	var out map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["error"] != "internal error" || out["request_id"] != id {
		t.Errorf("want generic error with request_id %q, got %v", id, out)
	}
}
