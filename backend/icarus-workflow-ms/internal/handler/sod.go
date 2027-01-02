package handler

// Security WP5 (F10): cart ownership and segregation of duties.
//
//   - Only the requester can change a cart (requireCartOwner).
//   - A cart, and the audit trail of its executions, is visible to the
//     requester, platform admins, and the approvers of its steps (assigned
//     user, holder of the assigned role, or whoever acted, including delegates).
//   - A requester can never approve, reject or delegate a step of their own
//     request, and a step can't be delegated to the requester. There is no
//     admin override (decided 2026-12-31: never).

import (
	"icarus-common/authz"
	"net/http"

	"icarus-common/crypto"
	"icarus-workflow-ms/internal/models"
)

// requireCartOwner writes 403 and returns false unless the caller requested the cart.
func (s *HandlerServer) requireCartOwner(w http.ResponseWriter, cart *models.AccessCart, claims *crypto.CustomClaims) bool {
	if claims == nil || cart.RequesterID != claims.Subject {
		s.respondWithError(w, http.StatusForbidden, "not your cart")
		return false
	}
	return true
}

// isStepParticipant reports whether the caller is, or was, an approver of any of the steps.
func isStepParticipant(claims *crypto.CustomClaims, steps []models.ExecutionNode) bool {
	for _, st := range steps {
		if st.AssignedToUserID != nil && *st.AssignedToUserID == claims.Subject {
			return true
		}
		if st.ActedByUserID != nil && *st.ActedByUserID == claims.Subject {
			return true
		}
		if st.AssignedToRole != nil {
			for _, r := range claims.Roles {
				if r == *st.AssignedToRole {
					return true
				}
			}
		}
	}
	return false
}

// canViewCart: the requester, a platform admin, or an approver of any step in the cart.
func (s *HandlerServer) canViewCart(claims *crypto.CustomClaims, cart *models.AccessCart) bool {
	if claims == nil {
		return false
	}
	if cart.RequesterID == claims.Subject || authz.IsPlatformAdmin(claims) {
		return true
	}
	steps, err := s.Repo.ListStepsForCart(cart.ID)
	if err != nil {
		return false
	}
	return isStepParticipant(claims, steps)
}

// canViewExecution: the requester, a platform admin, or an approver of a step of this execution.
func (s *HandlerServer) canViewExecution(claims *crypto.CustomClaims, executionID string) bool {
	if claims == nil {
		return false
	}
	requester, err := s.Repo.GetRequesterForExecution(executionID)
	if err != nil {
		return false
	}
	if requester == claims.Subject || authz.IsPlatformAdmin(claims) {
		return true
	}
	steps, err := s.Repo.ListStepsForExecution(executionID)
	if err != nil {
		return false
	}
	return isStepParticipant(claims, steps)
}

// requesterOfStep returns the requester of the request a step belongs to ("" if unknown).
func (s *HandlerServer) requesterOfStep(step *models.ExecutionNode) string {
	requester, err := s.Repo.GetRequesterForExecution(step.ExecutionID)
	if err != nil {
		return ""
	}
	return requester
}
