package handler

import (
	"icarus-admin-ms/internal/crypto"
	"icarus-admin-ms/internal/securitylog"
	"net/http"
)

// Admin gates (Security WP3, F7). Copied in auth-ms and workflow-ms; change all together.
//
// Route table (admin-ms):
//   PlatformAdminRequired:  tenants (list, create, update, delete), POST modules,
//                           POST/PUT/DELETE applications
//   ModuleAccessRequired:   GET modules (filtered to owned), GET applications (picker),
//                           and the per-module routes below, whose handlers then check
//                           ownership of that module (isModuleOwner / canViewModule):
//                           PUT/DELETE modules/{id}, GET modules/{id}/manifest,
//                           GET/POST/DELETE modules/{id}/applications[/{appCode}]

// isPlatformAdmin is true only for an unscoped user token holding "admin".
// Login resolves roles in the system scope (system-tenant / icarus-auth-ms);
// a token from /token/scope carries tenant_id/module_code and that tenant's
// roles, so a tenant- or module-level role called "admin" must not pass.
func isPlatformAdmin(claims *crypto.CustomClaims) bool {
	if claims == nil || claims.Type != "user" || claims.TenantID != "" || claims.ModuleCode != "" {
		return false
	}
	return hasRole(claims, "admin")
}

// PlatformAdminRequired authenticates like ModuleAccessRequired, then requires a
// platform admin. Module owners are refused.
func (s *HandlerServer) PlatformAdminRequired(next http.HandlerFunc) http.HandlerFunc {
	return s.ModuleAccessRequired(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := r.Context().Value(claimsContextKey).(*crypto.CustomClaims)
		if !isPlatformAdmin(claims) {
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
