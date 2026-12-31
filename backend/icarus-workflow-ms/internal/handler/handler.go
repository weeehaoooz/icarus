package handler

import (
	"context"
	"encoding/json"
	"icarus-workflow-ms/internal/crypto"
	"icarus-workflow-ms/internal/repository"
	"icarus-workflow-ms/internal/securitylog"
	"icarus-workflow-ms/internal/svcauth"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type contextKey string

const claimsKey contextKey = "claims"

// HandlerServer holds shared dependencies for all handlers.
type HandlerServer struct {
	Repo       *repository.SQLRepository
	Verifier   *crypto.TokenVerifier
	AdminMSURL string
	SSEBroker  *SSEBroker
	SecLogger  *securitylog.Logger
	// Internal authenticates calls to admin-ms's internal listener (nil: calls fail closed).
	Internal *svcauth.Client
}

func NewHandlerServer(repo *repository.SQLRepository, verifier *crypto.TokenVerifier, adminMSURL string) *HandlerServer {
	return &HandlerServer{
		Repo:       repo,
		Verifier:   verifier,
		AdminMSURL: adminMSURL,
		SSEBroker:  NewSSEBroker(),
		SecLogger:  securitylog.NewLogger("icarus-workflow-ms"),
	}
}

// RegisterRoutes maps all workflow-ms routes to the mux.
func (s *HandlerServer) RegisterRoutes(mux *http.ServeMux) {
	// Cart lifecycle (auth required)
	mux.HandleFunc("POST /api/v1/access/carts", s.AuthRequired(s.CreateCartHandler))
	mux.HandleFunc("GET /api/v1/access/carts", s.AuthRequired(s.ListCartsHandler))
	mux.HandleFunc("GET /api/v1/access/carts/{cart_id}", s.AuthRequired(s.GetCartHandler))
	mux.HandleFunc("DELETE /api/v1/access/carts/{cart_id}", s.AuthRequired(s.DeleteCartHandler))
	mux.HandleFunc("POST /api/v1/access/carts/{cart_id}/items", s.AuthRequired(s.AddCartItemHandler))
	mux.HandleFunc("DELETE /api/v1/access/carts/{cart_id}/items/{item_id}", s.AuthRequired(s.RemoveCartItemHandler))
	mux.HandleFunc("POST /api/v1/access/carts/{cart_id}/submit", s.AuthRequired(s.SubmitCartHandler))
	mux.HandleFunc("POST /api/v1/access/carts/{cart_id}/withdraw", s.AuthRequired(s.WithdrawCartHandler))
	mux.HandleFunc("POST /api/v1/access/carts/{cart_id}/bump", s.AuthRequired(s.BumpCartHandler))

	// Approver inbox (auth required)
	mux.HandleFunc("GET /api/v1/workflow/inbox", s.AuthRequired(s.GetInboxHandler))
	mux.HandleFunc("POST /api/v1/workflow/steps/{step_id}/approve", s.AuthRequired(s.ApproveStepHandler))
	mux.HandleFunc("POST /api/v1/workflow/steps/{step_id}/reject", s.AuthRequired(s.RejectStepHandler))
	mux.HandleFunc("POST /api/v1/workflow/steps/{step_id}/delegate", s.AuthRequired(s.DelegateStepHandler))

	// SSE (auth required — long-lived)
	mux.HandleFunc("GET /api/v1/workflow/events", s.AuthRequired(s.SSEHandler))

	// Audit
	mux.HandleFunc("GET /api/v1/workflow/instances/{instance_id}/audit-trail", s.AuthRequired(s.AuditTrailHandler))

	// Admin workflow definition management
	mux.HandleFunc("GET /api/v1/workflow/definitions", s.PlatformAdminRequired(s.ListWorkflowDefinitionsHandler))
	mux.HandleFunc("POST /api/v1/workflow/definitions", s.PlatformAdminRequired(s.CreateWorkflowTemplateHandler))
	mux.HandleFunc("GET /api/v1/workflow/definitions/templates", s.PlatformAdminRequired(s.ListWorkflowsWithRoleMappingHandler))
	mux.HandleFunc("GET /api/v1/workflow/definitions/{id}", s.AuthRequired(s.GetWorkflowByIDHandler))
	mux.HandleFunc("GET /api/v1/workflow/definitions/history/{definition_key}", s.PlatformAdminRequired(s.GetDefinitionHistoryHandler))
	mux.HandleFunc("GET /api/v1/workflow/definitions/roles/{role_id}", s.AuthRequired(s.GetRoleWorkflowHandler))
	// Dispatchers for conflicting definitions endpoints
	mux.HandleFunc("PUT /api/v1/workflow/definitions/roles/{role_id}/map", s.PlatformAdminRequired(s.MapWorkflowToRoleHandler))
	mux.HandleFunc("PUT /api/v1/workflow/definitions/{first}/{second}", s.PlatformAdminRequired(s.PutDefinitionsDispatcher))
	mux.HandleFunc("DELETE /api/v1/workflow/definitions/{first}/{second}/{third}", s.PlatformAdminRequired(s.DeleteDefinitionsDispatcher))

	// Admin request management
	mux.HandleFunc("GET /api/v1/admin/carts", s.PlatformAdminRequired(s.AdminListCartsHandler))
	mux.HandleFunc("POST /api/v1/admin/housekeeping/archive", s.PlatformAdminRequired(s.AdminHousekeepingArchiveHandler))
	mux.HandleFunc("POST /api/v1/admin/housekeeping/delete", s.PlatformAdminRequired(s.AdminHousekeepingDeleteHandler))

}

// ─── Middleware ───────────────────────────────────────────────────────────────

// AuthRequired validates JWT and injects claims into context.
// For SSE connections (EventSource cannot set custom headers),
// the token may also be passed as a ?token= query parameter.
func (s *HandlerServer) AuthRequired(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tokenStr := ""

		if authHeader := r.Header.Get("Authorization"); authHeader != "" {
			parts := strings.Split(authHeader, " ")
			if len(parts) == 2 && strings.ToLower(parts[0]) == "bearer" {
				tokenStr = parts[1]
			}
		}

		// Fallback: ?token= query param for SSE / EventSource clients
		if tokenStr == "" {
			tokenStr = r.URL.Query().Get("token")
		}

		if tokenStr == "" {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAccessControl,
				Action:         "ACCESS_DENIED",
				Severity:       securitylog.SeverityWarn,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: r.URL.Path,
				Status:         securitylog.StatusFailure,
				Details:        map[string]interface{}{"reason": "missing authorization"},
			})
			s.respondWithError(w, http.StatusUnauthorized, "missing authorization")
			return
		}

		claims, err := s.Verifier.VerifyToken(tokenStr)
		if err != nil {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAccessControl,
				Action:         "ACCESS_DENIED",
				Severity:       securitylog.SeverityWarn,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: r.URL.Path,
				Status:         securitylog.StatusFailure,
				Details:        map[string]interface{}{"reason": "invalid token: " + err.Error()},
			})
			s.respondWithError(w, http.StatusUnauthorized, "invalid token: "+err.Error())
			return
		}
		// Only user tokens may act as a user (F2): a client token's sub is a client_id.
		if claims.Type != "user" {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAccessControl,
				Action:         "ACCESS_DENIED",
				Severity:       securitylog.SeverityWarn,
				Actor:          claims.Subject,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: r.URL.Path,
				Status:         securitylog.StatusFailure,
				Details:        map[string]interface{}{"reason": "user token required", "token_type": claims.Type},
			})
			s.respondWithError(w, http.StatusUnauthorized, "user token required")
			return
		}
		ctx := context.WithValue(r.Context(), claimsKey, claims)
		next(w, r.WithContext(ctx))
	}
}

// PlatformAdminRequired wraps AuthRequired and requires a platform admin
// (Security WP3, F7). Owning a module no longer passes: workflow templates are
// global, not per module. Every admin route in this service uses this gate.
func (s *HandlerServer) PlatformAdminRequired(next http.HandlerFunc) http.HandlerFunc {
	return s.AuthRequired(func(w http.ResponseWriter, r *http.Request) {
		claims := r.Context().Value(claimsKey).(*crypto.CustomClaims)
		if !isPlatformAdmin(claims) {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAccessControl,
				Action:         "ACCESS_DENIED",
				Severity:       securitylog.SeverityWarn,
				Actor:          claims.Subject,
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

func (s *HandlerServer) claimsFrom(r *http.Request) *crypto.CustomClaims {
	claims, _ := r.Context().Value(claimsKey).(*crypto.CustomClaims)
	return claims
}

// ─── Middleware: CORS & Logging ───────────────────────────────────────────────

func (s *HandlerServer) LoggerMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("[Workflow MS] %s %s %s - %s", r.Method, r.URL.Path, r.Proto, time.Since(start))
	})
}

func (s *HandlerServer) CORSMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Cache-Control")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

func (s *HandlerServer) respondWithJSON(w http.ResponseWriter, status int, payload interface{}) {
	response, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(response)
}

func (s *HandlerServer) respondWithError(w http.ResponseWriter, status int, message string) {
	s.respondWithJSON(w, status, map[string]string{"error": message})
}

func (s *HandlerServer) decodeJSON(r *http.Request, dst interface{}) error {
	return json.NewDecoder(r.Body).Decode(dst)
}

// roleNamePattern limits role names used in internal URLs (F5).
var roleNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// isPlatformAdmin is true only for an unscoped user token holding "admin"
// (Security WP3, F7; copied in auth-ms and admin-ms, change all together).
// Login resolves roles in the system scope (system-tenant / icarus-auth-ms);
// a token from /token/scope carries tenant_id/module_code and that tenant's
// roles, so a tenant- or module-level role called "admin" must not pass.
func isPlatformAdmin(claims *crypto.CustomClaims) bool {
	if claims == nil || claims.Type != "user" || claims.TenantID != "" || claims.ModuleCode != "" {
		return false
	}
	for _, role := range claims.Roles {
		if role == "admin" {
			return true
		}
	}
	return false
}
