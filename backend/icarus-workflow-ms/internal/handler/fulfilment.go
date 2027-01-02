package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/url"
	"strings"

	"github.com/google/uuid"

	"icarus-common/securitylog"
	"icarus-workflow-ms/internal/models"
)

// fulfillApprovedItem calls auth-ms's internal role-grant endpoint when an
// access-request execution reaches COMPLETED (Phase 5 WP1).
func (s *HandlerServer) fulfillApprovedItem(ctx context.Context, requesterSub, roleID, correlationID, entityID string) {
	if requesterSub == "" || roleID == "" {
		return
	}
	if s.AuthMSURL == "" || s.Internal == nil {
		log.Printf("[Fulfilment] Warning: auth-ms internal client not configured; skipping grant of %q to %q", roleID, requesterSub)
		return
	}

	payload, err := json.Marshal(map[string]string{"role_id": roleID})
	if err != nil {
		return
	}
	endpoint := strings.TrimRight(s.AuthMSURL, "/") + "/api/v1/internal/users/" + url.PathEscape(requesterSub) + "/roles/grant"
	resp, err := s.Internal.Post(endpoint, "application/json", bytes.NewReader(payload))
	if err != nil {
		s.recordFulfilmentFailure(ctx, requesterSub, roleID, correlationID, entityID, err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		s.recordFulfilmentFailure(ctx, requesterSub, roleID, correlationID, entityID, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
		return
	}

	_ = s.Repo.WriteAuditLog(&models.AuditLog{
		ID:            uuid.New().String(),
		EntityType:    "WORKFLOW_INSTANCE",
		EntityID:      entityID,
		ActorUserID:   "system",
		Action:        "ROLE_GRANTED",
		AfterState:    fmt.Sprintf(`{"user_id":%q,"role_id":%q}`, requesterSub, roleID),
		CorrelationID: correlationID,
	})
	s.SecLogger.LogEvent(ctx, securitylog.Event{
		EventType:      securitylog.DomainWorkflow,
		Action:         "ROLE_GRANTED",
		Severity:       securitylog.SeverityInfo,
		Actor:          "icarus-workflow-ms",
		Subject:        requesterSub,
		TargetResource: roleID,
		Status:         securitylog.StatusSuccess,
	})
}

func (s *HandlerServer) recordFulfilmentFailure(ctx context.Context, requesterSub, roleID, correlationID, entityID, reason string) {
	log.Printf("[Fulfilment] Failed to grant role %q to %q: %s", roleID, requesterSub, reason)
	_ = s.Repo.WriteAuditLog(&models.AuditLog{
		ID:            uuid.New().String(),
		EntityType:    "WORKFLOW_INSTANCE",
		EntityID:      entityID,
		ActorUserID:   "system",
		Action:        "ROLE_GRANT_FAILED",
		AfterState:    fmt.Sprintf(`{"user_id":%q,"role_id":%q,"reason":%q}`, requesterSub, roleID, reason),
		CorrelationID: correlationID,
	})
	s.SecLogger.LogEvent(ctx, securitylog.Event{
		EventType:      securitylog.DomainWorkflow,
		Action:         "ROLE_GRANT_FAILED",
		Severity:       securitylog.SeverityError,
		Actor:          "icarus-workflow-ms",
		Subject:        requesterSub,
		TargetResource: roleID,
		Status:         securitylog.StatusFailure,
		Details:        map[string]interface{}{"reason": reason},
	})
}
