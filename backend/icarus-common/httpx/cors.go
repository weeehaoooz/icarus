// Package httpx holds HTTP helpers shared by every Icarus service: the CORS
// allowlist and request IDs (Security WP6, F12).
package httpx

// CORS allowlist (Security WP6, F12).
//
// ICARUS_CORS_ORIGINS is a comma-separated list of exact origins
// (e.g. "https://console.example.gov"). Unset means no CORS headers at all: the
// console is same-origin behind nginx (and the ng dev proxy), so it needs none.
// "*" is refused. A matched Origin is echoed back with Vary: Origin. A preflight
// (OPTIONS) from an origin not on the list gets 403 with no CORS headers.

import (
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
)

const (
	corsAllowMethods = "GET, POST, PUT, DELETE, OPTIONS"
	corsAllowHeaders = "Content-Type, Authorization, Cache-Control"
)

var (
	corsMu      sync.RWMutex
	corsOrigins map[string]bool
	corsOnce    sync.Once
)

func parseCORSOrigins(list string) map[string]bool {
	out := map[string]bool{}
	for _, o := range strings.Split(list, ",") {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if o == "" {
			continue
		}
		if o == "*" {
			log.Printf("[CORS] ignoring \"*\" in ICARUS_CORS_ORIGINS: list exact origins instead")
			continue
		}
		out[o] = true
	}
	return out
}

// SetCORSOrigins replaces the allowlist (tests).
func SetCORSOrigins(list string) {
	corsOnce.Do(func() {})
	corsMu.Lock()
	corsOrigins = parseCORSOrigins(list)
	corsMu.Unlock()
}

func corsOriginAllowed(origin string) bool {
	corsOnce.Do(func() {
		corsMu.Lock()
		corsOrigins = parseCORSOrigins(os.Getenv("ICARUS_CORS_ORIGINS"))
		corsMu.Unlock()
	})
	corsMu.RLock()
	defer corsMu.RUnlock()
	return origin != "" && corsOrigins[origin]
}

// ApplyCORS sets CORS headers for allowed origins and answers preflights.
// It returns true when the request has been fully handled.
func ApplyCORS(w http.ResponseWriter, r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin != "" {
		w.Header().Add("Vary", "Origin")
	}
	allowed := corsOriginAllowed(origin)
	if allowed {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", corsAllowMethods)
		w.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
	}
	if r.Method == http.MethodOptions {
		if origin != "" && !allowed {
			w.WriteHeader(http.StatusForbidden)
		} else {
			w.WriteHeader(http.StatusNoContent)
		}
		return true
	}
	// Non-preflight requests pass through; the browser enforces CORS on the response.
	return false
}
