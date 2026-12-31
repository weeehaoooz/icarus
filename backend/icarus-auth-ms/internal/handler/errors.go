package handler

// Security WP6 (F12): request IDs and generic error responses.
//
// Every request gets a server-generated ID (an incoming X-Request-ID is
// ignored), returned in the X-Request-ID response header and in every error
// body as "request_id". Internal error details (DB, driver, LDAP, upstream
// text) are logged server-side with that ID and never sent to the client:
// use serverError for any failure that carries an err.
// Copied in all three services; change together.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
)

const requestIDHeader = "X-Request-ID"

type requestIDKey struct{}

func newRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b)
}

// withRequestID assigns a fresh request ID, ignoring any client-supplied one.
func withRequestID(w http.ResponseWriter, r *http.Request) (*http.Request, string) {
	id := newRequestID()
	w.Header().Set(requestIDHeader, id)
	return r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)), id
}

// RequestIDFrom returns the request ID stored by LoggerMiddleware ("" if none).
func RequestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// writeError writes {"error": message, "request_id": id}. The ID comes from
// the response header set by LoggerMiddleware, so callers don't need r.
func (s *HandlerServer) writeError(w http.ResponseWriter, status int, message string) {
	body := map[string]string{"error": message}
	if id := w.Header().Get(requestIDHeader); id != "" {
		body["request_id"] = id
	}
	s.respondWithJSON(w, status, body)
}

// serverError logs err with the request ID, method and path, and responds
// with publicMsg only.
func (s *HandlerServer) serverError(w http.ResponseWriter, r *http.Request, status int, publicMsg string, err error) {
	id := w.Header().Get(requestIDHeader)
	if id == "" {
		id = RequestIDFrom(r.Context())
	}
	log.Printf("[error] request_id=%s %s %s status=%d msg=%q err=%v", id, r.Method, r.URL.Path, status, publicMsg, err)
	s.writeError(w, status, publicMsg)
}
