package handler

import (
	"encoding/json"
	"icarus-auth-ms/internal/crypto"
	"net/http"
	"strings"

	"icarus-common/authz"
	"icarus-common/securitylog"
)

// InternalRole is the role a client must hold to call service-to-service routes.
const InternalRole = authz.InternalRole

// RegisterInternalRoutes maps the service-to-service routes. They are served on a
// separate listener (INTERNAL_PORT) that is never exposed through the Ingress or the
// frontend, and every route also requires a service token (F4).
func (s *HandlerServer) RegisterInternalRoutes(mux *http.ServeMux) {
	// Services fetch their own tokens without leaving the internal network.
	mux.HandleFunc("GET /.well-known/openid-configuration", s.DiscoveryHandler)
	mux.HandleFunc("POST /oauth/token", s.OAuthTokenHandler)
	mux.HandleFunc("POST /oauth/introspect", s.IntrospectHandler)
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
	mux.HandleFunc("POST /api/v1/internal/users/resolve", s.ServiceRequired(s.InternalResolveUsersHandler))
	mux.HandleFunc("POST /api/v1/internal/roles/resolve", s.ServiceRequired(s.InternalResolveRolesHandler))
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
		if claims.Type != crypto.PrincipalClient {
			deny(http.StatusForbidden, "service token required", claims.Subject)
			return
		}
		for _, role := range claims.Roles {
			if role == InternalRole {
				r.Header.Set("X-Service-Client", claims.Name())
				next(w, r)
				return
			}
		}
		deny(http.StatusForbidden, "client lacks "+InternalRole, claims.Subject)
	}
}

// maxResolve bounds one resolve request.
const maxResolve = 500

// InternalResolveUsersHandler POST /api/v1/internal/users/resolve
// {"ids": [...public ids...], "usernames": [...]} -> {"users": [{"id", "username"}]}.
// Services use it to show names for token subs, to turn a typed username into a
// sub (delegation), and for the one-time username -> UUID data migration (Phase 2 WP3).
func (s *HandlerServer) InternalResolveUsersHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs       []string `json:"ids"`
		Usernames []string `json:"usernames"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.IDs)+len(req.Usernames) > maxResolve {
		s.respondWithError(w, http.StatusBadRequest, "too many values to resolve")
		return
	}
	users, err := s.Repo.ResolveUsers(req.IDs, req.Usernames)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to resolve users", err)
		return
	}
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{"users": users})
}

// InternalResolveRolesHandler POST /api/v1/internal/roles/resolve
// {"refs": [...role ids or names...]} -> {"roles": [{"ref", "id", "name"}]}.
// A ref resolves if it is a role ID, or the name of exactly one global role;
// unknown and ambiguous refs are left out. workflow-ms uses it to turn role names
// in templates and pre-WP4 steps into role IDs, the token role format (Phase 2 WP4).
func (s *HandlerServer) InternalResolveRolesHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Refs []string `json:"refs"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Refs) > maxResolve {
		s.respondWithError(w, http.StatusBadRequest, "too many values to resolve")
		return
	}
	roles, err := s.Repo.ResolveRoleRefs(req.Refs)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to resolve roles", err)
		return
	}
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{"roles": roles})
}
