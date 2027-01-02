package handler

import (
	"encoding/json"
	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/ratelimit"
	"icarus-auth-ms/internal/repository"
	"icarus-common/httpx"
	"icarus-common/securitylog"
	"log"
	"net/http"
	"time"
)

type HandlerServer struct {
	Repo           *repository.SQLRepository
	TokenMgr       *crypto.TokenManager
	SecLogger      *securitylog.Logger
	IPLimiter      *ratelimit.IPLimiter
	AttemptTracker *ratelimit.AttemptTracker
	// AllowSelfRegistration enables POST /api/v1/register (off by default, F9).
	AllowSelfRegistration bool
	// RegisterLimiter rate-limits self-registration per client IP.
	RegisterLimiter *ratelimit.IPLimiter
}

func NewHandlerServer(repo *repository.SQLRepository, tokenMgr *crypto.TokenManager) *HandlerServer {
	return &HandlerServer{
		Repo:            repo,
		TokenMgr:        tokenMgr,
		SecLogger:       securitylog.NewLogger("icarus-auth-ms"),
		IPLimiter:       ratelimit.NewIPLimiter(10, 1*time.Minute),      // 10 requests per minute per IP
		AttemptTracker:  ratelimit.NewAttemptTracker(5, 15*time.Minute), // 5 failures -> 15 min lock
		RegisterLimiter: ratelimit.NewIPLimiter(10, 1*time.Minute),      // like login: 10 per minute per IP
	}
}

// RegisterRoutes maps all Auth Server routes to the multiplexer.
func (s *HandlerServer) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/register", s.RegisterHandler)
	mux.HandleFunc("POST /api/v1/login", s.LoginHandler)
	mux.HandleFunc("POST /api/v1/login/passkey/begin", s.PasskeyLoginBeginHandler)
	mux.HandleFunc("POST /api/v1/login/passkey/finish", s.PasskeyLoginFinishHandler)
	mux.HandleFunc("POST /api/v1/refresh", s.RefreshHandler)
	mux.HandleFunc("POST /api/v1/logout", s.LogoutHandler)

	// There is deliberately no public client registration: clients are created and
	// their keys rotated only through the admin /api/v1/admin/clients endpoints (F1).
	// OIDC Discovery, Authorization Code + PKCE SSO, UserInfo, and standard /oauth/token.
	// Legacy POST /api/v1/client/token stays until callers migrate.
	mux.HandleFunc("GET /.well-known/openid-configuration", s.DiscoveryHandler)
	mux.HandleFunc("GET /authorize", s.AuthorizeHandler)
	mux.HandleFunc("POST /oauth/authorize/complete", s.AuthorizeCompleteHandler)
	mux.HandleFunc("POST /oauth/token", s.OAuthTokenHandler)
	mux.HandleFunc("POST /oauth/introspect", s.IntrospectHandler)
	mux.HandleFunc("GET /userinfo", s.UserInfoHandler)
	mux.HandleFunc("GET /end_session", s.EndSessionHandler)
	mux.HandleFunc("POST /end_session", s.EndSessionHandler)
	mux.HandleFunc("POST /revoke", s.RevokeHandler)
	mux.HandleFunc("POST /api/v1/client/token", s.ClientTokenHandler)
	mux.HandleFunc("GET /api/v1/certs", s.CertsHandler)
	mux.HandleFunc("GET /certs", s.CertsHandler)
	mux.HandleFunc("GET /api/v1/verify", s.VerifyTokenHandler)
	// /api/v1/internal/* routes are not served here: see RegisterInternalRoutes (F4).
	mux.HandleFunc("POST /api/v1/token/scope", s.TokenScopeHandler)

	// Profile and password APIs for authenticated users
	mux.HandleFunc("GET /api/v1/me", s.UserRequired(s.MeGetHandler))
	mux.HandleFunc("GET /api/v1/me/roles", s.UserRequired(s.MeRolesHandler))
	mux.HandleFunc("GET /api/v1/me/permissions", s.UserRequired(s.MePermissionsHandler))
	mux.HandleFunc("GET /api/v1/roles", s.UserRequired(s.AdminListRolesHandler))
	mux.HandleFunc("PUT /api/v1/me", s.UserRequired(s.MeUpdateHandler))
	mux.HandleFunc("PUT /api/v1/me/password", s.UserRequired(s.MeChangePasswordHandler))
	mux.HandleFunc("POST /api/v1/me/mfa/totp/enroll", s.UserRequired(s.TOTPEnrollHandler))
	mux.HandleFunc("POST /api/v1/me/mfa/totp/verify", s.UserRequired(s.TOTPVerifyHandler))
	mux.HandleFunc("DELETE /api/v1/me/mfa/totp", s.UserRequired(s.TOTPDisableHandler))
	mux.HandleFunc("POST /api/v1/me/mfa/passkeys/register/begin", s.UserRequired(s.PasskeyRegisterBeginHandler))
	mux.HandleFunc("POST /api/v1/me/mfa/passkeys/register/finish", s.UserRequired(s.PasskeyRegisterFinishHandler))
	mux.HandleFunc("GET /api/v1/me/mfa/passkeys", s.UserRequired(s.PasskeyListHandler))
	mux.HandleFunc("DELETE /api/v1/me/mfa/passkeys/{id}", s.UserRequired(s.PasskeyDeleteHandler))

	// User directory endpoints — accessible by all authenticated users, exposes only safe fields
	mux.HandleFunc("GET /api/v1/users", s.UserRequired(s.UserDirectoryHandler))
	mux.HandleFunc("GET /api/v1/users/{id}/roles", s.UserRequired(s.UserRolesPublicHandler))

	// Admin APIs for RBAC CRM
	mux.HandleFunc("GET /api/v1/admin/users", s.PlatformAdminRequired(s.AdminListUsersHandler))
	mux.HandleFunc("POST /api/v1/admin/users", s.PlatformAdminRequired(s.AdminCreateUserHandler))
	mux.HandleFunc("GET /api/v1/admin/users/{id}", s.PlatformAdminRequired(s.AdminGetUserHandler))
	mux.HandleFunc("PUT /api/v1/admin/users/{id}", s.PlatformAdminRequired(s.AdminUpdateUserHandler))
	mux.HandleFunc("PUT /api/v1/admin/users/{id}/status", s.PlatformAdminRequired(s.AdminUpdateUserStatusHandler))
	mux.HandleFunc("DELETE /api/v1/admin/users/{id}", s.PlatformAdminRequired(s.AdminDeleteUserHandler))
	mux.HandleFunc("POST /api/v1/admin/users/{id}/roles", s.PlatformAdminRequired(s.AdminAssignUserRoleHandler))
	mux.HandleFunc("DELETE /api/v1/admin/users/{id}/roles/{roleId}", s.PlatformAdminRequired(s.AdminRevokeUserRoleHandler))
	mux.HandleFunc("DELETE /api/v1/admin/users/{id}/roles", s.PlatformAdminRequired(s.AdminRevokeUserRoleHandler))

	mux.HandleFunc("GET /api/v1/admin/clients", s.PlatformAdminRequired(s.AdminListClientsHandler))
	mux.HandleFunc("POST /api/v1/admin/clients", s.PlatformAdminRequired(s.AdminCreateClientHandler))
	mux.HandleFunc("GET /api/v1/admin/clients/{id}", s.PlatformAdminRequired(s.AdminGetClientHandler))
	mux.HandleFunc("PUT /api/v1/admin/clients/{id}", s.PlatformAdminRequired(s.AdminUpdateClientHandler))
	mux.HandleFunc("DELETE /api/v1/admin/clients/{id}", s.PlatformAdminRequired(s.AdminDeleteClientHandler))

	mux.HandleFunc("GET /api/v1/admin/roles", s.PlatformAdminRequired(s.AdminListRolesHandler))
	mux.HandleFunc("POST /api/v1/admin/roles", s.PlatformAdminRequired(s.AdminCreateRoleHandler))
	mux.HandleFunc("PUT /api/v1/admin/roles/{id}", s.PlatformAdminRequired(s.AdminUpdateRoleHandler))
	mux.HandleFunc("DELETE /api/v1/admin/roles/{id}", s.PlatformAdminRequired(s.AdminDeleteRoleHandler))

	mux.HandleFunc("GET /api/v1/admin/applications", s.PlatformAdminRequired(s.AdminListApplicationsHandler))
	mux.HandleFunc("GET /api/v1/admin/permissions", s.PlatformAdminRequired(s.AdminListPermissionsHandler))

	// LDAP configuration endpoints
	mux.HandleFunc("GET /api/v1/admin/ldap-config", s.PlatformAdminRequired(s.AdminGetLDAPConfigHandler))
	mux.HandleFunc("PUT /api/v1/admin/ldap-config", s.PlatformAdminRequired(s.AdminUpdateLDAPConfigHandler))
	mux.HandleFunc("POST /api/v1/admin/ldap-config/test", s.PlatformAdminRequired(s.AdminTestLDAPConfigHandler))
}

// LoggerMiddleware logs requests and their latency.
func (s *HandlerServer) LoggerMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		r, reqID := httpx.WithRequestID(w, r)
		next.ServeHTTP(w, r)
		log.Printf("[Auth MS] %s %s %s - %s request_id=%s", r.Method, r.URL.Path, r.Proto, time.Since(start), reqID)
	})
}

// Helper to send JSON responses
func (s *HandlerServer) respondWithJSON(w http.ResponseWriter, status int, payload interface{}) {
	response, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(response)
}

// Helper to send JSON errors
func (s *HandlerServer) respondWithError(w http.ResponseWriter, status int, message string) {
	s.writeError(w, status, message)
}

// CORSMiddleware handles cross-origin requests from the frontend CRM.
func (s *HandlerServer) CORSMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if httpx.ApplyCORS(w, r) { // allowlist from ICARUS_CORS_ORIGINS (cors.go)
			return
		}

		next.ServeHTTP(w, r)
	})
}
