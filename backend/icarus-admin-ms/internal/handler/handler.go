package handler

import (
	"encoding/json"
	"icarus-admin-ms/internal/crypto"
	"icarus-admin-ms/internal/repository"
	"icarus-admin-ms/internal/securitylog"
	"icarus-admin-ms/internal/svcauth"
	"log"
	"net/http"
	"time"
)

type HandlerServer struct {
	Repo      *repository.SQLRepository
	Verifier  *crypto.TokenVerifier
	AuthMSURL string
	SecLogger *securitylog.Logger
	// Internal authenticates calls to auth-ms's internal listener (nil: calls fail closed).
	Internal *svcauth.Client
}

func NewHandlerServer(repo *repository.SQLRepository, verifier *crypto.TokenVerifier, authMSURL string) *HandlerServer {
	return &HandlerServer{
		Repo:      repo,
		Verifier:  verifier,
		AuthMSURL: authMSURL,
		SecLogger: securitylog.NewLogger("icarus-admin-ms"),
	}
}

// RegisterRoutes maps all platform-ms routes to the multiplexer.
func (s *HandlerServer) RegisterRoutes(mux *http.ServeMux) {
	// The admin-ms gateway was removed (Security WP2, F6). Gatewaying belongs in Nomos.

	// Module self-registration: a platform admin, or a client bound to that module
	// (role icarus:module:<code>). Checked inside the handler, which knows the code.
	mux.HandleFunc("POST /api/v1/governance/modules/register", s.OnboardModuleHandler)

	// Gates (WP3, F7): see the route table in gates.go.
	// Admin APIs for Tenants
	mux.HandleFunc("GET /api/v1/tenants", s.PlatformAdminRequired(s.AdminListTenantsHandler))
	mux.HandleFunc("POST /api/v1/tenants", s.PlatformAdminRequired(s.AdminCreateTenantHandler))
	mux.HandleFunc("PUT /api/v1/tenants/{id}", s.PlatformAdminRequired(s.AdminUpdateTenantHandler))
	mux.HandleFunc("DELETE /api/v1/tenants/{id}", s.PlatformAdminRequired(s.AdminDeleteTenantHandler))

	// Admin APIs for Modules
	mux.HandleFunc("GET /api/v1/modules", s.ModuleAccessRequired(s.AdminListModulesHandler))
	mux.HandleFunc("POST /api/v1/modules", s.PlatformAdminRequired(s.AdminCreateModuleHandler))
	mux.HandleFunc("PUT /api/v1/modules/{id}", s.ModuleAccessRequired(s.AdminUpdateModuleHandler))
	mux.HandleFunc("DELETE /api/v1/modules/{id}", s.ModuleAccessRequired(s.AdminDeleteModuleHandler))
	mux.HandleFunc("GET /api/v1/modules/{id}/manifest", s.ModuleAccessRequired(s.AdminGetModuleManifestHandler))

	// Admin APIs for Applications
	mux.HandleFunc("GET /api/v1/applications", s.ModuleAccessRequired(s.AdminListApplicationsHandler))
	mux.HandleFunc("POST /api/v1/applications", s.PlatformAdminRequired(s.AdminCreateApplicationHandler))
	mux.HandleFunc("PUT /api/v1/applications/{id}", s.PlatformAdminRequired(s.AdminUpdateApplicationHandler))
	mux.HandleFunc("DELETE /api/v1/applications/{id}", s.PlatformAdminRequired(s.AdminDeleteApplicationHandler))

	// Admin APIs for Module Application Onboarding
	mux.HandleFunc("GET /api/v1/modules/{id}/applications", s.ModuleAccessRequired(s.AdminListModuleApplicationsHandler))
	mux.HandleFunc("POST /api/v1/modules/{id}/applications", s.ModuleAccessRequired(s.AdminOnboardApplicationHandler))
	mux.HandleFunc("DELETE /api/v1/modules/{id}/applications/{appCode}", s.ModuleAccessRequired(s.AdminOffboardApplicationHandler))

	// /api/v1/internal/* routes are served on the internal listener: RegisterInternalRoutes.
}

// LoggerMiddleware logs requests and latency.
func (s *HandlerServer) LoggerMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("[Platform Gateway] %s %s %s - %s", r.Method, r.URL.Path, r.Proto, time.Since(start))
	})
}

// CORSMiddleware handles CORS headers.
func (s *HandlerServer) CORSMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// Helper to send JSON response.
func (s *HandlerServer) respondWithJSON(w http.ResponseWriter, status int, payload interface{}) {
	response, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(response)
}

// Helper to send JSON error.
func (s *HandlerServer) respondWithError(w http.ResponseWriter, status int, message string) {
	s.respondWithJSON(w, status, map[string]string{"error": message})
}
