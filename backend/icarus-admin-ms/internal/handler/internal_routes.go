package handler

import (
	"net/http"
	"regexp"
	"strings"

	"icarus-admin-ms/internal/crypto"
	"icarus-admin-ms/internal/securitylog"
)

// InternalRole is the role a client must hold to call service-to-service routes.
const InternalRole = "icarus:internal"

var roleNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// ValidRoleName reports whether a role name is safe to use in an internal URL (F5).
func ValidRoleName(name string) bool { return roleNamePattern.MatchString(name) }

// RegisterInternalRoutes maps the service-to-service routes. They are served on a
// separate listener (INTERNAL_PORT) that is never exposed, and require a service
// token (Security WP2, F4).
func (s *HandlerServer) RegisterInternalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/internal/roles", s.ServiceRequired(s.InternalListRolesHandler))
	mux.HandleFunc("GET /api/v1/internal/roles/{role_name}/members", s.ServiceRequired(s.InternalListRoleMembersHandler))
}

// bearerClaims verifies the request's bearer token, or returns nil.
func (s *HandlerServer) bearerClaims(r *http.Request) *crypto.CustomClaims {
	parts := strings.SplitN(r.Header.Get("Authorization"), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
		return nil
	}
	claims, err := s.Verifier.VerifyToken(parts[1])
	if err != nil {
		return nil
	}
	return claims
}

func hasRole(claims *crypto.CustomClaims, role string) bool {
	for _, r := range claims.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// ServiceRequired accepts only client tokens that hold InternalRole.
func (s *HandlerServer) ServiceRequired(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		claims := s.bearerClaims(r)
		switch {
		case claims == nil:
			s.denyInternal(w, r, http.StatusUnauthorized, "service token required", "")
		case claims.Type != "client" || !hasRole(claims, InternalRole):
			s.denyInternal(w, r, http.StatusForbidden, "client with "+InternalRole+" required", claims.Subject)
		default:
			next(w, r)
		}
	}
}

func (s *HandlerServer) denyInternal(w http.ResponseWriter, r *http.Request, status int, reason, actor string) {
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

// ModuleRegistrarRole is the role a client needs to (re-)register module <code>.
func ModuleRegistrarRole(code string) string { return "icarus:module:" + code }

// canRegisterModule: a platform admin (user token with the admin role), or a
// client bound to this module. Security WP3 narrows "admin" to the system scope.
func canRegisterModule(claims *crypto.CustomClaims, code string) bool {
	if claims == nil {
		return false
	}
	switch claims.Type {
	case "user":
		return hasRole(claims, "admin")
	case "client":
		return hasRole(claims, ModuleRegistrarRole(code))
	}
	return false
}
