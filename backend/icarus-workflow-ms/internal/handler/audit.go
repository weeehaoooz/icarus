package handler

import "net/http"

// AuditTrailHandler GET /api/v1/workflow/instances/{instance_id}/audit-trail
//
// instance_id is an execution ID. Only the requester, the approvers of that
// execution and platform admins may read it (Security WP5, F10); anyone else,
// or an ID that isn't an execution, gets 404.
func (s *HandlerServer) AuditTrailHandler(w http.ResponseWriter, r *http.Request) {
	instanceID := r.PathValue("instance_id")
	if !s.canViewExecution(s.claimsFrom(r), instanceID) {
		s.respondWithError(w, http.StatusNotFound, "instance not found")
		return
	}
	logs, err := s.Repo.GetAuditTrail(instanceID)
	if err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to load audit trail")
		return
	}
	s.nameAudit(logs)
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{
		"instance_id": instanceID,
		"events":      logs,
	})
}
