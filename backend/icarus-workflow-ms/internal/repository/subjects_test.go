package repository

// Phase 2 WP3: a USER candidate typed into a template as a username is assigned
// by subject (public UUID) when the execution starts.

import (
	"path/filepath"
	"testing"

	"icarus-workflow-ms/internal/models"
)

func TestP2WP3_UserCandidateResolvedToSubject(t *testing.T) {
	db, err := InitDB(filepath.Join(t.TempDir(), "wf.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r := NewSQLRepository(db)
	const bobID = "b0b00000-0000-4000-8000-000000000002"
	r.ResolveUserRef = func(ref string) (string, bool) {
		if ref == "bob" {
			return bobID, true
		}
		return "", false
	}
	wf, err := r.CreateStandaloneWorkflow("admin-subject", models.UpsertWorkflowRequest{
		Name: "wf",
		Nodes: []models.UpsertNodeRequest{{
			ID: "n1", Name: "Approve", Type: "APPROVAL", DependsOn: []string{},
			Config: map[string]interface{}{"candidates": []models.WorkflowCandidate{{Type: "USER", Value: "bob"}, {Type: "USER", Value: "ghost"}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.CreateCart(&models.AccessCart{ID: "c1", RequesterID: "alice-subject", Status: "SUBMITTED"}); err != nil {
		t.Fatal(err)
	}
	if err := r.AddCartItem(&models.CartItem{ID: "i1", CartID: "c1", RoleID: "r", RoleName: "r", Status: "PENDING"}); err != nil {
		t.Fatal(err)
	}
	steps, err := r.StartExecutionAndProgress(&models.Execution{ID: "e1", WorkflowID: wf.ID, CartItemID: "i1", Status: "IN_PROGRESS"}, "alice-subject")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, s := range steps {
		if s.AssignedToUserID != nil {
			got[*s.AssignedToUserID] = true
		}
	}
	if !got[bobID] || got["bob"] {
		t.Errorf("USER candidate bob: want assigned to %s, got %v", bobID, got)
	}
	if !got["ghost"] {
		t.Errorf("unresolvable candidate should be kept as-is, got %v", got)
	}
}
