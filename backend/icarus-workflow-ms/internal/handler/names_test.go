package handler

// Phase 2 WP3: responses carry the stored subject plus a *_name for display.

import (
	"encoding/json"
	"testing"

	"icarus-workflow-ms/internal/models"
)

func TestP2WP3_ResponsesCarryDisplayNames(t *testing.T) {
	e := newWP5Env(t)
	if err := e.s.Repo.WriteAuditLog(&models.AuditLog{ID: "log-alice", EntityType: "WORKFLOW_INSTANCE", EntityID: e.execID, ActorUserID: wp5IDs["alice"], Action: "COMMENTED"}); err != nil {
		t.Fatal(err)
	}

	var cart models.AccessCart
	_ = json.Unmarshal(e.do(wp5Alice, "GET", "/carts/"+e.cartID, "").Body.Bytes(), &cart)
	if cart.RequesterID != wp5IDs["alice"] || cart.RequesterName != "alice" {
		t.Errorf("cart: want requester_id=<alice uuid>, requester_name=alice, got %q / %q", cart.RequesterID, cart.RequesterName)
	}

	var trail struct{ Events []models.AuditLog }
	_ = json.Unmarshal(e.do(wp5Alice, "GET", "/instances/"+e.execID+"/audit-trail", "").Body.Bytes(), &trail)
	found := false
	for _, ev := range trail.Events {
		if ev.ID == "log-alice" {
			found = ev.ActorName == "alice"
		}
		if ev.ActorUserID == "system" && ev.ActorName != "" {
			t.Errorf("system actor got a name: %q", ev.ActorName)
		}
	}
	if !found {
		t.Errorf("audit event by alice should carry actor_name=alice: %+v", trail.Events)
	}

	var inbox struct{ Items []models.InboxItem }
	_ = json.Unmarshal(e.do(wp5Bob, "GET", "/inbox", "").Body.Bytes(), &inbox)
	if len(inbox.Items) != 1 || inbox.Items[0].RequesterName != "alice" {
		t.Errorf("inbox: want one item with requester_name=alice, got %+v", inbox.Items)
	}

	// No directory: names are omitted, IDs still returned.
	e.s.Users = nil
	cart = models.AccessCart{}
	_ = json.Unmarshal(e.do(wp5Alice, "GET", "/carts/"+e.cartID, "").Body.Bytes(), &cart)
	if cart.RequesterID != wp5IDs["alice"] || cart.RequesterName != "" {
		t.Errorf("without directory: got %q / %q", cart.RequesterID, cart.RequesterName)
	}
}
