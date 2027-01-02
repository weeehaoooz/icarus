package handler

import (
	"icarus-common/authz"
	"icarus-common/crypto"
	"icarus-common/securitylog"
	"net/http"
)

// Admin gates (Security WP3, F7). The platform-admin check is icarus-common/authz.IsPlatformAdmin.
//
// Route table (admin-ms):
//   PlatformAdminRequired:  tenants (list, create, update, delete), POST modules,
//                           POST/PUT/DELETE applications
//   ModuleAccessRequired:   GET modules (filtered to owned), GET applications (picker),
//                           and the per-module routes below, whose handlers then check
//                           ownership of that module (isModuleOwner / canViewModule):
//                           PUT/DELETE modules/{id}, GET modules/{id}/manifest,
//                           GET/POST/DELETE modules/{id}/applications[/{appCode}]

// PlatformAdminRequired authenticates like ModuleAccessRequired, then requires a
// platform admin. Module owners are refused.
func (s *HandlerServer) PlatformAdminRequired(next http.HandlerFunc) http.HandlerFunc {
	return s.ModuleAccessRequired(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := r.Context().Value(claimsContextKey).(*crypto.CustomClaims)
		if !authz.IsPlatformAdmin(claims) {
			actor := ""
			if claims != nil {
				actor = claims.Subject
			}
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAccessControl,
				Action:         "ACCESS_DENIED",
				Severity:       securitylog.SeverityWarn,
				Actor:          actor,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: r.URL.Path,
				Status:         securitylog.StatusFailure,
				Details:        map[string]interface{}{"reason": "platform admin required"},
			})
			s.respondWithError(w, http.StatusForbidden, "forbidden: platform admin required")
			return
		}
		next(w, r)
	})
}
