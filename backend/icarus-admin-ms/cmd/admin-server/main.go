package main

import (
	"icarus-admin-ms/internal/bff"
	"icarus-admin-ms/internal/handler"
	"icarus-admin-ms/internal/repository"
	"icarus-common/crypto"
	"icarus-common/svcauth"
	"log"
	"net/http"
	"os"

	"github.com/joho/godotenv"
)

func main() {
	// Load env file
	if err := godotenv.Load("env/.env"); err != nil {
		log.Println("No .env file found; using default configuration")
	}

	log.Println("Starting Platform Microservice...")

	dbPath := "./platform.db"
	if envDbPath := os.Getenv("DATABASE_PATH"); envDbPath != "" {
		dbPath = envDbPath
	}

	dbConn, err := repository.InitDB(dbPath)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	log.Printf("Database initialized at %s", dbPath)
	defer dbConn.Close()

	repo := repository.NewSQLRepository(dbConn)

	authMsCertsURL := "http://localhost:8080/api/v1/certs" // JWKS; keys selected by kid (Phase 2 WP2)
	if envCertsURL := os.Getenv("AUTH_MS_CERTS_URL"); envCertsURL != "" {
		authMsCertsURL = envCertsURL
	}
	// Tokens must carry iss = ICARUS_ISSUER and aud = icarus (Phase 2 WP3).
	issuer, err := crypto.IssuerFromEnv()
	if err != nil {
		log.Fatalf("Refusing to start: %v", err)
	}
	crypto.SetIssuer(issuer)
	verifier := crypto.NewTokenVerifier(authMsCertsURL)

	// AUTH_MS_URL is auth-ms's INTERNAL listener: internal routes and service tokens.
	authMsBaseURL := "http://localhost:9080"
	if envAuthURL := os.Getenv("AUTH_MS_URL"); envAuthURL != "" {
		authMsBaseURL = envAuthURL
	}

	server := handler.NewHandlerServer(repo, verifier, authMsBaseURL)
	defer server.SecLogger.Close()

	internalClient, err := svcauth.FromEnv(authMsBaseURL)
	if err != nil {
		log.Fatalf("Service identity: %v", err)
	}
	if internalClient == nil {
		log.Println("No service identity configured (ICARUS_SERVICE_CLIENT_ID / ICARUS_SERVICE_KEY_FILE); calls to auth-ms will fail")
	}
	server.Internal = internalClient

	// Optional Icarus Console BFF (Phase 3 SSO): enabled when client id + callback URL are set.
	if bffClientID, bffCallback := os.Getenv("ICARUS_BFF_CLIENT_ID"), os.Getenv("ICARUS_BFF_CALLBACK_URL"); bffClientID != "" && bffCallback != "" {
		keyPath := os.Getenv("ICARUS_BFF_KEY_FILE")
		if keyPath == "" {
			keyPath = os.Getenv("ICARUS_SERVICE_KEY_FILE")
		}
		if keyPath == "" {
			log.Fatalf("BFF enabled but neither ICARUS_BFF_KEY_FILE nor ICARUS_SERVICE_KEY_FILE is set")
		}
		privKey, err := bff.LoadPrivateKeyPEM(keyPath)
		if err != nil {
			log.Fatalf("BFF key load failed: %v", err)
		}
		rp, err := bff.New(bff.Config{
			ClientID:        bffClientID,
			IssuerURL:       authMsBaseURL,
			PublicIssuerURL: issuer,
			CallbackURL:     bffCallback,
			PostLogoutURL:   os.Getenv("ICARUS_BFF_POST_LOGOUT_URL"),
			PrivateKey:      privKey,
			JWKSURL:         authMsCertsURL,
		})
		if err != nil {
			log.Fatalf("BFF init failed: %v", err)
		}
		server.BFF = rp
		log.Printf("Console BFF enabled (client_id=%s)", bffClientID)
	}

	mux := http.NewServeMux()
	server.RegisterRoutes(mux)

	// Health check endpoint
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	})

	port := "8081"
	if envPort := os.Getenv("PORT"); envPort != "" {
		port = envPort
	}
	log.Printf("Server listening on port %s", port)

	httpServer := &http.Server{
		Addr:    ":" + port,
		Handler: server.CORSMiddleware(server.LoggerMiddleware(mux)),
	}

	// Internal listener: service-to-service routes only, never exposed publicly.
	internalPort := "9081"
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
