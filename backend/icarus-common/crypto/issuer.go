package crypto

// Issuer and audience configuration (Phase 2 WP3). Every Icarus service reads
// the same ICARUS_ISSUER: auth-ms puts it in iss, and every verifier requires it.

import (
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Audience is the aud of console/service tokens, accepted by auth-ms, admin-ms
// and workflow-ms. Other relying parties (Nomos, Atlas) will get their own.
const Audience = "icarus"

// DevIssuer is used when ICARUS_ISSUER is unset and ICARUS_ENV=dev.
const DevIssuer = "http://localhost:8080"

// Leeway tolerates small clock skew between pods for exp/nbf/iat.
const Leeway = 30 * time.Second

// ErrIssuerNotConfigured: ICARUS_ISSUER is unset outside dev.
var ErrIssuerNotConfigured = errors.New("ICARUS_ISSUER is not set (required unless ICARUS_ENV=dev)")

var (
	issuerMu     sync.RWMutex
	issuer       string
	issuerLoaded bool
)

// IssuerFromEnv returns ICARUS_ISSUER (trailing "/" trimmed), DevIssuer when unset
// in dev, or ErrIssuerNotConfigured. Services call it at startup and refuse to start
// on error, then pass the value to SetIssuer.
func IssuerFromEnv() (string, error) {
	iss := strings.TrimRight(strings.TrimSpace(os.Getenv("ICARUS_ISSUER")), "/")
	if iss != "" {
		return iss, nil
	}
	if os.Getenv("ICARUS_ENV") == "dev" {
		return DevIssuer, nil
	}
	return "", ErrIssuerNotConfigured
}

// SetIssuer fixes the issuer every verifier in this process requires.
func SetIssuer(iss string) {
	issuerMu.Lock()
	defer issuerMu.Unlock()
	issuer, issuerLoaded = strings.TrimRight(iss, "/"), true
}

// Issuer returns the configured issuer, loading it from the environment on first
// use if SetIssuer wasn't called. "" means not configured: verification fails.
func Issuer() string {
	issuerMu.RLock()
	if issuerLoaded {
		defer issuerMu.RUnlock()
		return issuer
	}
	issuerMu.RUnlock()
	iss, _ := IssuerFromEnv()
	SetIssuer(iss)
	return iss
}

// ValidationOptions are the parser options every Icarus access-token check uses:
// iss must equal Issuer(), aud must contain Audience, exp is required, and nbf/iat
// are honoured with Leeway. With no issuer configured it pins an impossible
// issuer, so every token is rejected (fail closed).
func ValidationOptions() []jwt.ParserOption {
	iss := Issuer()
	if iss == "" {
		iss = "\x00unconfigured"
	}
	return []jwt.ParserOption{
		jwt.WithIssuer(iss),
		jwt.WithAudience(Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(Leeway),
		jwt.WithValidMethods([]string{"RS256"}),
	}
}
