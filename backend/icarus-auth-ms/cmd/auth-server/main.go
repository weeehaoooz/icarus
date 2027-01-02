package main

import (
	"crypto/rsa"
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
	if len(os.Args) > 1 && os.Args[1] == "keys" {
		os.Exit(runKeysCommand(os.Args[2:]))
	}
	// Load .env file if present
	if err := godotenv.Load("env/.env"); err != nil {
		log.Println("No .env file found; using system environment variables")
	}

	log.Println("Starting Auth Microservice...")

	// Signing keys (Security WP7, F13; Phase 2 WP2). Either a ring directory
	// ICARUS_SIGNING_KEYS_DIR of <kid>.pem files (ICARUS_SIGNING_KEY_ACTIVE picks
	// the signer when there are several), or the single-file layout:
	// ICARUS_SIGNING_KEY_FILE, else <KEYS_DIR>/app.rsa (kid = key thumbprint).
	// Keys are generated only when ICARUS_ENV=dev.
	devMode := strings.EqualFold(os.Getenv("ICARUS_ENV"), "dev")
	activeKid := os.Getenv("ICARUS_SIGNING_KEY_ACTIVE")
	var ring *crypto.KeyRing
	var keySource string
	var generatedKey bool
	var err error
	if keysDir := os.Getenv("ICARUS_SIGNING_KEYS_DIR"); keysDir != "" {
		ring, generatedKey, err = crypto.LoadKeyRing(keysDir, activeKid, devMode)
		keySource = keysDir
	} else {
		if activeKid != "" {
			log.Fatalf("Refusing to start: ICARUS_SIGNING_KEY_ACTIVE requires ICARUS_SIGNING_KEYS_DIR")
		}
		keySource = os.Getenv("ICARUS_SIGNING_KEY_FILE")
		if keySource == "" {
			keysDir := "./keys"
			if envKeysDir := os.Getenv("KEYS_DIR"); envKeysDir != "" {
				keysDir = envKeysDir
			}
			keySource = filepath.Join(keysDir, "app.rsa")
		}
		var privKey *rsa.PrivateKey
		privKey, generatedKey, err = crypto.LoadSigningKey(keySource, devMode)
		if err == nil {
			ring = crypto.SingleKeyRing(privKey)
		}
	}
	if errors.Is(err, crypto.ErrSigningKeyMissing) {
		log.Fatalf("Refusing to start: %v. Provide RSA signing keys via ICARUS_SIGNING_KEYS_DIR (or ICARUS_SIGNING_KEY_FILE / KEYS_DIR/app.rsa); they are generated automatically only when ICARUS_ENV=dev", err)
	}
	if err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}
	if generatedKey {
		log.Printf("WARNING: ICARUS_ENV=dev: generated a new %d-bit signing key in %s", ring.Active.Private.N.BitLen(), keySource)
	}
	kids := make([]string, len(ring.Keys))
	for i, k := range ring.Keys {
		kids[i] = k.Kid
	}
	log.Printf("Signing keys loaded from %s: active kid %s (%d bits); published: %s", keySource, ring.Active.Kid, ring.Active.Private.N.BitLen(), strings.Join(kids, ", "))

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
	tokenMgr := crypto.NewTokenManagerWithRing(ring, issuer)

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
