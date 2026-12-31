package handler

// Display names (Phase 2 WP3): rows store token subjects (public UUIDs). Responses
// add the matching username in *_name fields, resolved through s.Users (auth-ms,
// cached). If auth-ms can't be reached the names are simply omitted and the UI
// falls back to the ID.

import "icarus-workflow-ms/internal/models"

func (s *HandlerServer) nameCarts(carts []models.AccessCart) {
	var ids []string
	for _, c := range carts {
		ids = append(ids, c.RequesterID)
		for _, p := range c.PendingSteps {
			if p.AssignedToUserID != nil {
				ids = append(ids, *p.AssignedToUserID)
			}
		}
	}
	names := s.Users.Names(ids...)
	for i := range carts {
		carts[i].RequesterName = names[carts[i].RequesterID]
		for j := range carts[i].PendingSteps {
			if id := carts[i].PendingSteps[j].AssignedToUserID; id != nil {
				carts[i].PendingSteps[j].AssignedToUserName = names[*id]
			}
		}
	}
}

func (s *HandlerServer) nameCart(c *models.AccessCart) {
	if c == nil {
		return
	}
	one := []models.AccessCart{*c}
	s.nameCarts(one)
	*c = one[0]
}

func (s *HandlerServer) nameInbox(items []models.InboxItem) {
	ids := make([]string, len(items))
	for i, it := range items {
		ids[i] = it.RequesterID
	}
	names := s.Users.Names(ids...)
	for i := range items {
		items[i].RequesterName = names[items[i].RequesterID]
	}
}

func (s *HandlerServer) nameAudit(logs []models.AuditLog) {
	ids := make([]string, len(logs))
	for i, l := range logs {
		ids[i] = l.ActorUserID
	}
	names := s.Users.Names(ids...)
	for i := range logs {
		logs[i].ActorName = names[logs[i].ActorUserID]
	}
}

func (s *HandlerServer) nameWorkflows(ws []models.Workflow) {
	ids := make([]string, len(ws))
	for i, w := range ws {
		ids[i] = w.CreatedBy
	}
	names := s.Users.Names(ids...)
	for i := range ws {
		ws[i].CreatedByName = names[ws[i].CreatedBy]
	}
}

func (s *HandlerServer) nameWorkflow(w *models.Workflow) {
	if w == nil {
		return
	}
	w.CreatedByName = s.Users.Name(w.CreatedBy)
	if w.CreatedByName == w.CreatedBy {
		w.CreatedByName = ""
	}
}
