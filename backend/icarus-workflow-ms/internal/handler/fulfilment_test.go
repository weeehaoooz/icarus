package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"icarus-common/svcauth"
	"icarus-workflow-ms/internal/repository"
)

func TestFulfillApprovedItem_CallsAuthMSAndAudits(t *testing.T) {
	db, err := repository.InitDB(filepath.Join(t.TempDir(), "wf_fulfil.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	repo := repository.NewSQLRepository(db)

	var (
		gotPath   string
		gotRoleID string
	)
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/client/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"access_token": "fake-svc-token",
				"expires_in":   "300",
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/roles/grant"):
			gotPath = r.URL.Path
			var body struct {
				RoleID string `json:"role_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotRoleID = body.RoleID
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "granted"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer authSrv.Close()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	srv := NewHandlerServer(repo, nil, "")
	defer srv.SecLogger.Close()
	srv.AuthMSURL = authSrv.URL
	srv.Internal = svcauth.New(authSrv.URL, "svc-workflow-ms", key)

	const (
		requesterSub = "7c9e6679-7425-40de-944b-e07fc1f90ae7"
		roleID       = "icarus-auth-ms:viewer"
	)
	srv.fulfillApprovedItem(context.Background(), requesterSub, roleID, "corr-1", "exec-1")

	wantPath := "/api/v1/internal/users/" + requesterSub + "/roles/grant"
	if gotPath != wantPath || gotRoleID != roleID {
		t.Fatalf("unexpected grant request: path=%q (want %q) role_id=%q (want %q)", gotPath, wantPath, gotRoleID, roleID)
	}

	logs, err := repo.GetAuditTrail("exec-1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range logs {
		if l.Action == "ROLE_GRANTED" && l.EntityID == "exec-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected ROLE_GRANTED audit entry, got %+v", logs)
	}
}
