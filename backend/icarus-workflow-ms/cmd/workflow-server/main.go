package main

import (
	"icarus-common/crypto"
	"icarus-common/svcauth"
	"icarus-workflow-ms/internal/handler"
	"icarus-workflow-ms/internal/identity"
	"icarus-workflow-ms/internal/repository"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

func main() {
	if err := godotenv.Load("env/.env"); err != nil {
		log.Println("No .env file found; using default configuration")
	}

	log.Println("Starting Workflow Microservice...")

	dbPath := "./workflow.db"
	if v := os.Getenv("DATABASE_PATH"); v != "" {
		dbPath = v
	}

	dbConn, err := repository.InitDB(dbPath)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	log.Printf("Database initialized at %s", dbPath)
	defer dbConn.Close()

	repo := repository.NewSQLRepository(dbConn)

	authMsCertsURL := "http://localhost:8080/api/v1/certs" // JWKS; keys selected by kid (Phase 2 WP2)
	if v := os.Getenv("AUTH_MS_CERTS_URL"); v != "" {
		authMsCertsURL = v
	}
	// Tokens must carry iss = ICARUS_ISSUER and aud = icarus (Phase 2 WP3).
	issuer, err := crypto.IssuerFromEnv()
	if err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}
	crypto.SetIssuer(issuer)
	verifier := crypto.NewTokenVerifier(authMsCertsURL)

	// Both URLs are INTERNAL listeners: ADMIN_MS_URL for approver resolution, and
	// AUTH_MS_URL for this service's own service token.
	adminMSURL := "http://localhost:9081"
	if v := os.Getenv("ADMIN_MS_URL"); v != "" {
		adminMSURL = strings.TrimRight(v, "/")
	}
	authMSURL := "http://localhost:9080"
	if v := os.Getenv("AUTH_MS_URL"); v != "" {
		authMSURL = strings.TrimRight(v, "/")
	}

	srv := handler.NewHandlerServer(repo, verifier, adminMSURL)
	srv.AuthMSURL = authMSURL
	defer srv.SecLogger.Close()

	internalClient, err := svcauth.FromEnv(authMSURL)
	if err != nil {
		log.Fatalf("Service identity: %v", err)
	}
	if internalClient == nil {
		log.Println("No service identity configured (ICARUS_SERVICE_CLIENT_ID / ICARUS_SERVICE_KEY_FILE); approver resolution will fail")
	}
	srv.Internal = internalClient

	// Subjects are public UUIDs (Phase 2 WP3): resolve names via auth-ms, accept
	// typed usernames in templates, and migrate pre-switch username rows once.
	srv.Users = identity.NewDirectory(identity.HTTPResolver(authMSURL, internalClient.Post), 5*time.Minute)
	repo.ResolveUserRef = srv.Users.SubjectFor
	identity.MigrateSubjectsInBackground(repo, srv.Users, log.Printf)
	// Token roles are role IDs (Phase 2 WP4): resolve ROLE candidates to IDs at
	// execution start, and rewrite pre-WP4 step role names once.
	roles := identity.NewRoleDirectory(identity.HTTPRoleResolver(authMSURL, internalClient.Post), 5*time.Minute)
	repo.ResolveRoleRef = roles.RoleIDFor
	identity.MigrateStepRolesInBackground(repo, roles, log.Printf)

	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy","service":"icarus-workflow-ms"}`))
	})

	port := "8082"
	if v := os.Getenv("PORT"); v != "" {
		port = v
	}
	log.Printf("Workflow service listening on port %s", port)

	httpSrv := &http.Server{
		Addr:    ":" + port,
		Handler: srv.CORSMiddleware(srv.LoggerMiddleware(mux)),
	}
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}
}
