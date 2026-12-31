package handler

// Security WP5 (F10): cart ownership, audit-trail visibility and segregation of
// duties. These tests only go through HTTP handlers, against a real SQLite DB.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"icarus-workflow-ms/internal/crypto"
	"icarus-workflow-ms/internal/models"
	"icarus-workflow-ms/internal/repository"
)

type wp5Env struct {
	s      *HandlerServer
	mux    *http.ServeMux
	cartID string // alice's submitted cart, with one pending step for role "approvers"
	itemID string
	execID string
	stepID string
	draft  string // alice's draft cart
}

var (
	wp5Alice   = &crypto.CustomClaims{Type: "user", Roles: []string{"approvers", "admin"}} // requester, also an approver and platform admin
	wp5Bob     = &crypto.CustomClaims{Type: "user", Roles: []string{"approvers"}}
	wp5Carol   = &crypto.CustomClaims{Type: "user", Roles: []string{"viewer"}}
	wp5Admin   = &crypto.CustomClaims{Type: "user", Roles: []string{"admin"}}
	wp5Mallory = &crypto.CustomClaims{Type: "user", Roles: []string{"viewer"}}
)

func init() {
	wp5Alice.Subject, wp5Bob.Subject, wp5Carol.Subject = "alice", "bob", "carol"
	wp5Admin.Subject, wp5Mallory.Subject = "root", "mallory"
}

func newWP5Env(t *testing.T) *wp5Env {
	t.Helper()
	db, err := repository.InitDB(filepath.Join(t.TempDir(), "wf.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := repository.NewSQLRepository(db)
	s := NewHandlerServer(repo, nil, "")
	e := &wp5Env{s: s, mux: http.NewServeMux(), cartID: "cart-1", itemID: "item-1", execID: "exec-1", stepID: "step-1", draft: "cart-draft"}

	if _, err := db.Exec(`INSERT INTO workflows (id, name, definition_key, status, created_by) VALUES ('wf-1','wf','wf-key','ACTIVE','root')`); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(repo.CreateCart(&models.AccessCart{ID: e.cartID, RequesterID: "alice", Status: "IN_PROGRESS"}))
	must(repo.AddCartItem(&models.CartItem{ID: e.itemID, CartID: e.cartID, RoleID: "r1", RoleName: "r1", Status: "IN_PROGRESS"}))
	must(repo.CreateWorkflowInstance(&models.Execution{ID: e.execID, WorkflowID: "wf-1", CartItemID: e.itemID, Status: "IN_PROGRESS"}))
	role := "approvers"
	must(repo.CreateWorkflowStep(&models.ExecutionNode{ID: e.stepID, ExecutionID: e.execID, NodeID: "n1", NodeName: "Approve", AssignedToRole: &role}))
	must(repo.WriteAuditLog(&models.AuditLog{ID: "log-1", EntityType: "WORKFLOW_INSTANCE", EntityID: e.execID, ActorUserID: "system", Action: "STARTED"}))
	must(repo.CreateCart(&models.AccessCart{ID: e.draft, RequesterID: "alice", Status: "DRAFT"}))
	must(repo.AddCartItem(&models.CartItem{ID: "item-d", CartID: e.draft, RoleID: "r2", RoleName: "r2", Status: "PENDING"}))

	// Bypass token verification: inject claims directly, as AuthRequired would.
	for pattern, h := range map[string]http.HandlerFunc{
		"GET /carts/{cart_id}":                     s.GetCartHandler,
		"POST /carts/{cart_id}/items":              s.AddCartItemHandler,
		"DELETE /carts/{cart_id}/items/{item_id}":  s.RemoveCartItemHandler,
		"POST /carts/{cart_id}/submit":             s.SubmitCartHandler,
		"POST /carts/{cart_id}/withdraw":           s.WithdrawCartHandler,
		"POST /carts/{cart_id}/bump":               s.BumpCartHandler,
		"DELETE /carts/{cart_id}":                  s.DeleteCartHandler,
		"GET /instances/{instance_id}/audit-trail": s.AuditTrailHandler,
		"POST /steps/{step_id}/approve":            s.ApproveStepHandler,
		"POST /steps/{step_id}/reject":             s.RejectStepHandler,
		"POST /steps/{step_id}/delegate":           s.DelegateStepHandler,
		"GET /inbox":                               s.GetInboxHandler,
	} {
		e.mux.HandleFunc(pattern, h)
	}
	return e
}

func (e *wp5Env) do(c *crypto.CustomClaims, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req = req.WithContext(context.WithValue(req.Context(), claimsKey, c))
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func TestWP5_OnlyRequesterCanChangeCart(t *testing.T) {
	e := newWP5Env(t)
	for _, rt := range []struct{ method, path, body string }{
		{"POST", "/carts/" + e.draft + "/items", `{"role_id":"evil"}`},
		{"DELETE", "/carts/" + e.draft + "/items/item-d", ""},
		{"POST", "/carts/" + e.draft + "/submit", `{}`},
		{"POST", "/carts/" + e.cartID + "/withdraw", ""},
		{"POST", "/carts/" + e.cartID + "/bump", ""},
		{"DELETE", "/carts/" + e.draft, ""},
	} {
		// bob is an approver of cart-1 and root a platform admin: viewing is not changing.
		for _, c := range []*crypto.CustomClaims{wp5Mallory, wp5Bob, wp5Admin} {
			if rec := e.do(c, rt.method, rt.path, rt.body); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s %s: want 403, got %d (%s)", c.Subject, rt.method, rt.path, rec.Code, rec.Body)
			}
		}
	}
	if rec := e.do(wp5Alice, "POST", "/carts/"+e.draft+"/items", `{"role_id":"r3"}`); rec.Code != http.StatusCreated {
		t.Errorf("requester add item: want 201, got %d (%s)", rec.Code, rec.Body)
	}
	if rec := e.do(wp5Alice, "DELETE", "/carts/"+e.draft+"/items/item-d", ""); rec.Code != http.StatusNoContent {
		t.Errorf("requester remove item: want 204, got %d (%s)", rec.Code, rec.Body)
	}
}

func TestWP5_CartAndAuditTrailVisibility(t *testing.T) {
	e := newWP5Env(t)
	cases := []struct {
		c    *crypto.CustomClaims
		want int
		why  string
	}{
		{wp5Alice, 200, "requester"},
		{wp5Bob, 200, "holds the step's role"},
		{wp5Admin, 200, "platform admin"},
		{wp5Carol, 404, "unrelated user"},
		{wp5Mallory, 404, "unrelated user"},
	}
	for _, tc := range cases {
		if rec := e.do(tc.c, "GET", "/carts/"+e.cartID, ""); rec.Code != tc.want {
			t.Errorf("GET cart as %s (%s): want %d, got %d", tc.c.Subject, tc.why, tc.want, rec.Code)
		}
		rec := e.do(tc.c, "GET", "/instances/"+e.execID+"/audit-trail", "")
		if rec.Code != tc.want {
			t.Errorf("audit trail as %s (%s): want %d, got %d", tc.c.Subject, tc.why, tc.want, rec.Code)
		}
		if tc.want == 200 {
			var out struct{ Events []models.AuditLog }
			_ = json.Unmarshal(rec.Body.Bytes(), &out)
			if len(out.Events) == 0 {
				t.Errorf("audit trail as %s: want events, got none", tc.c.Subject)
			}
		}
	}
	// The draft has no steps: only its requester and platform admins see it.
	if rec := e.do(wp5Bob, "GET", "/carts/"+e.draft, ""); rec.Code != http.StatusNotFound {
		t.Errorf("approver of another cart reading draft: want 404, got %d", rec.Code)
	}
	// A cart ID is not an execution ID: no trail by guessing other IDs.
	if rec := e.do(wp5Carol, "GET", "/instances/"+e.cartID+"/audit-trail", ""); rec.Code != http.StatusNotFound {
		t.Errorf("audit trail by cart id for unrelated user: want 404, got %d", rec.Code)
	}
}

func TestWP5_RequesterCannotActOnOwnRequest(t *testing.T) {
	e := newWP5Env(t)
	// alice holds the assigned role and is a platform admin: no override.
	for _, action := range []string{"approve", "reject"} {
		if rec := e.do(wp5Alice, "POST", "/steps/"+e.stepID+"/"+action, `{"comment":"lgtm"}`); rec.Code != http.StatusForbidden {
			t.Errorf("requester %s own step: want 403, got %d (%s)", action, rec.Code, rec.Body)
		}
	}
	if rec := e.do(wp5Alice, "POST", "/steps/"+e.stepID+"/delegate", `{"delegate_to_user_id":"bob"}`); rec.Code != http.StatusForbidden {
		t.Errorf("requester delegate own step: want 403, got %d (%s)", rec.Code, rec.Body)
	}
	// A real approver can't hand the step to the requester either.
	if rec := e.do(wp5Bob, "POST", "/steps/"+e.stepID+"/delegate", `{"delegate_to_user_id":"alice"}`); rec.Code != http.StatusForbidden {
		t.Errorf("delegate to requester: want 403, got %d (%s)", rec.Code, rec.Body)
	}
	// None of the refused actions changed the step.
	if st, _ := e.s.Repo.GetWorkflowStep(e.stepID); st.Status != "PENDING" {
		t.Fatalf("step must still be pending, got %s", st.Status)
	}
	// Bob may delegate to carol (not the requester).
	if rec := e.do(wp5Bob, "POST", "/steps/"+e.stepID+"/delegate", `{"delegate_to_user_id":"carol"}`); rec.Code != http.StatusOK {
		t.Errorf("approver delegating to a third party: want 200, got %d (%s)", rec.Code, rec.Body)
	}
}

func TestWP5_InboxHidesOwnRequests(t *testing.T) {
	e := newWP5Env(t)
	count := func(c *crypto.CustomClaims) int {
		rec := e.do(c, "GET", "/inbox", "")
		var out struct{ Total int }
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out.Total
	}
	if n := count(wp5Alice); n != 0 {
		t.Errorf("requester inbox: want 0 of own steps, got %d", n)
	}
	if n := count(wp5Bob); n != 1 {
		t.Errorf("approver inbox: want 1, got %d", n)
	}
}
