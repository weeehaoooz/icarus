package handler

import (
	"net/http"
	"strings"

	"icarus-auth-ms/internal/securitylog"
)

// InternalRole is the role a client must hold to call service-to-service routes.
const InternalRole = "icarus:internal"

// RegisterInternalRoutes maps the service-to-service routes. They are served on a
// separate listener (INTERNAL_PORT) that is never exposed through the Ingress or the
// frontend, and every route also requires a service token (F4).
func (s *HandlerServer) RegisterInternalRoutes(mux *http.ServeMux) {
	// Services fetch their own tokens without leaving the internal network.
	mux.HandleFunc("POST /api/v1/client/token", s.ClientTokenHandler)
	mux.HandleFunc("GET /api/v1/certs", s.CertsHandler)
	mux.HandleFunc("GET /certs", s.CertsHandler)

	mux.HandleFunc("POST /api/v1/internal/modules/sync", s.ServiceRequired(s.InternalSyncModuleHandler))
	mux.HandleFunc("DELETE /api/v1/internal/modules/sync/{id}", s.ServiceRequired(s.InternalDeleteModuleHandler))
	mux.HandleFunc("GET /api/v1/internal/modules/{id}/roles-and-templates", s.ServiceRequired(s.InternalGetModuleRolesAndTemplatesHandler))
	mux.HandleFunc("POST /api/v1/internal/tenants/sync", s.ServiceRequired(s.InternalSyncTenantHandler))
	mux.HandleFunc("DELETE /api/v1/internal/tenants/sync/{id}", s.ServiceRequired(s.InternalDeleteTenantHandler))
	mux.HandleFunc("POST /api/v1/internal/applications/sync", s.ServiceRequired(s.InternalSyncApplicationHandler))
	mux.HandleFunc("DELETE /api/v1/internal/applications/sync/{id}", s.ServiceRequired(s.InternalDeleteApplicationHandler))
	mux.HandleFunc("POST /api/v1/internal/modules/{id}/applications/sync", s.ServiceRequired(s.InternalSyncOnboardApplicationHandler))
	mux.HandleFunc("DELETE /api/v1/internal/modules/{id}/applications/sync/{appCode}", s.ServiceRequired(s.InternalSyncOffboardApplicationHandler))
	mux.HandleFunc("GET /api/v1/internal/roles/{role_name}/members", s.ServiceRequired(s.InternalListRoleMembersHandler))
}

// ServiceRequired accepts only client tokens that hold InternalRole.
func (s *HandlerServer) ServiceRequired(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		deny := func(status int, reason, actor string) {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAccessControl,
				Action:         "INTERNAL_ACCESS_DENIED",
				Severity:       securitylog.SeverityWarn,
				Actor:          actor,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: r.URL.Path,
				Status:         securitylog.StatusFailure,
				Details:        map[string]interface{}{"reason": reason},
			})
			s.respondWithError(w, status, reason)
		}
		parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
			deny(http.StatusUnauthorized, "service token required", "")
			return
		}
		claims, err := s.TokenMgr.VerifyToken(parts[1])
		if err != nil {
			deny(http.StatusUnauthorized, "invalid service token", "")
			return
		}
		if claims.Type != "client" {
			deny(http.StatusForbidden, "service token required", claims.Subject)
			return
		}
		for _, role := range claims.Roles {
			if role == InternalRole {
				r.Header.Set("X-Service-Client", claims.Subject)
				next(w, r)
				return
			}
		}
		deny(http.StatusForbidden, "client lacks "+InternalRole, claims.Subject)
	}
}
