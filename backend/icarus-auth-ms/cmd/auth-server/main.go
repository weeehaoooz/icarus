package main

import (
	"errors"
	"icarus-auth-ms/internal/bootstrap"
	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/handler"
	"icarus-auth-ms/internal/repository"
	"icarus-auth-ms/internal/svcclients"
	commoncrypto "icarus-common/crypto"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/joho/godotenv"
)

func main() {
	// Load .env file if present
	if err := godotenv.Load("env/.env"); err != nil {
		log.Println("No .env file found; using system environment variables")
	}

	log.Println("Starting Auth Microservice...")

	// Signing key (Security WP7, F13): ICARUS_SIGNING_KEY_FILE (a Secret in Helm),
	// else <KEYS_DIR>/app.rsa. It is generated only when ICARUS_ENV=dev.
	signingKeyFile := os.Getenv("ICARUS_SIGNING_KEY_FILE")
	if signingKeyFile == "" {
		keysDir := "./keys"
		if envKeysDir := os.Getenv("KEYS_DIR"); envKeysDir != "" {
			keysDir = envKeysDir
		}
		signingKeyFile = filepath.Join(keysDir, "app.rsa")
	}
	privKey, generatedKey, err := crypto.LoadSigningKey(signingKeyFile, strings.EqualFold(os.Getenv("ICARUS_ENV"), "dev"))
	if errors.Is(err, crypto.ErrSigningKeyMissing) {
		log.Fatalf("Refusing to start: %v. Provide the RSA signing key via ICARUS_SIGNING_KEY_FILE (or KEYS_DIR/app.rsa); it is generated automatically only when ICARUS_ENV=dev", err)
	}
	if err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}
	pubKey := &privKey.PublicKey
	if generatedKey {
		log.Printf("WARNING: ICARUS_ENV=dev: generated a new %d-bit signing key at %s", privKey.N.BitLen(), signingKeyFile)
	}
	log.Printf("Signing key loaded from %s (%d bits)", signingKeyFile, privKey.N.BitLen())

	dbDriver := "sqlite"
	if envDbDriver := os.Getenv("DATABASE_DRIVER"); envDbDriver != "" {
		dbDriver = envDbDriver
	}

	var dbConnStr string
	if dbDriver == "postgres" {
		if envDbUrl := os.Getenv("DATABASE_URL"); envDbUrl != "" {
			dbConnStr = envDbUrl
		} else {
			log.Fatalf("DATABASE_URL environment variable is required when DATABASE_DRIVER is set to postgres")
		}
	} else {
		dbConnStr = "./auth.db"
		if envDbPath := os.Getenv("DATABASE_PATH"); envDbPath != "" {
			dbConnStr = envDbPath
		}
	}

	dbConn, err := repository.InitDB(dbDriver, dbConnStr)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	if dbDriver == "postgres" {
		log.Printf("Database initialized with driver %s (connection string masked)", dbDriver)
	} else {
		log.Printf("Database initialized with driver %s at %s", dbDriver, dbConnStr)
	}
	defer dbConn.Close()

	repo := repository.NewSQLRepository(dbConn, dbDriver)
	// First platform admin (Security WP4, F8): from env or a Secret, never a default.
	bootCfg, err := bootstrap.ConfigFromEnv()
	if err != nil {
		log.Fatalf("Bootstrap admin config: %v", err)
	}
	if err := bootstrap.Run(repo, bootCfg, log.Printf); err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}
	// iss of every token (Phase 2 WP3): ICARUS_ISSUER, required outside dev.
	issuer, err := commoncrypto.IssuerFromEnv()
	if err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}
	commoncrypto.SetIssuer(issuer)
	log.Printf("Token issuer: %s (aud %s)", issuer, commoncrypto.Audience)
	tokenMgr := crypto.NewTokenManager(privKey, pubKey, issuer)

	// Service clients for service-to-service calls (Security WP2, F4).
	// ICARUS_SERVICE_KEYS_DIR holds <client_id>.pem private keys (a Secret in Helm).
	// ICARUS_GENERATE_SERVICE_KEYS=svc-admin-ms,svc-workflow-ms creates missing keys
	// there, for local development without Helm only.
	var generate []string
	if v := os.Getenv("ICARUS_GENERATE_SERVICE_KEYS"); v != "" {
		generate = strings.Split(v, ",")
	}
	registered, err := svcclients.Bootstrap(repo, os.Getenv("ICARUS_SERVICE_KEYS_DIR"), generate)
	if err != nil {
		log.Fatalf("Failed to register service clients: %v", err)
	}
	if len(registered) == 0 {
		log.Println("No service clients configured (ICARUS_SERVICE_KEYS_DIR); internal routes will reject every call")
	} else {
		log.Printf("Registered service clients: %s", strings.Join(registered, ", "))
	}

	server := handler.NewHandlerServer(repo, tokenMgr)
	defer server.SecLogger.Close()
	// Public self-registration is off unless explicitly enabled (Security WP4, F9).
	server.AllowSelfRegistration = strings.EqualFold(os.Getenv("ICARUS_ALLOW_SELF_REGISTRATION"), "true")
	if server.AllowSelfRegistration {
		log.Println("Self-registration is ENABLED (POST /api/v1/register)")
	}

	mux := http.NewServeMux()
	server.RegisterRoutes(mux)

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	})

	port := "8080"
	if envPort := os.Getenv("PORT"); envPort != "" {
		port = envPort
	}
	log.Printf("Server listening on port %s", port)

	httpServer := &http.Server{
		Addr:    ":" + port,
		Handler: server.CORSMiddleware(server.LoggerMiddleware(mux)),
	}

	// Internal listener: service-to-service routes only, never exposed publicly.
	internalPort := "9080"
	if v := os.Getenv("INTERNAL_PORT"); v != "" {
		internalPort = v
	}
	internalMux := http.NewServeMux()
	server.RegisterInternalRoutes(internalMux)
	internalMux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	})
	go func() {
		log.Printf("Internal listener on port %s", internalPort)
		internalServer := &http.Server{Addr: ":" + internalPort, Handler: server.LoggerMiddleware(internalMux)}
		if err := internalServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Internal server error: %v", err)
		}
	}()

	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server error: %v", err)
	}
}
