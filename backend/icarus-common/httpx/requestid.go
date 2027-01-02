package httpx

// Security WP6 (F12): request IDs and generic error responses.
//
// Every request gets a server-generated ID (an incoming X-Request-ID is
// ignored), returned in the X-Request-ID response header and in every error
// body as "request_id". Internal error details (DB, driver, LDAP, upstream
// text) are logged server-side with that ID and never sent to the client:
// use the service's serverError for any failure that carries an err.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
)

// RequestIDHeader carries the request ID on every response.
const RequestIDHeader = "X-Request-ID"

type requestIDKey struct{}

func newRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b)
}

// WithRequestID assigns a fresh request ID, ignoring any client-supplied one.
func WithRequestID(w http.ResponseWriter, r *http.Request) (*http.Request, string) {
	id := newRequestID()
	w.Header().Set(RequestIDHeader, id)
	return r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)), id
}

// RequestIDFrom returns the request ID stored by WithRequestID ("" if none).
func RequestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// ErrorBody returns {"error": message, "request_id": id}. The ID comes from the
// response header set by WithRequestID, so callers don't need r.
func ErrorBody(w http.ResponseWriter, message string) map[string]string {
	body := map[string]string{"error": message}
	if id := w.Header().Get(RequestIDHeader); id != "" {
		body["request_id"] = id
	}
	return body
}

// LogServerError logs err with the request ID, method, path and status. The
// caller then responds with publicMsg only.
func LogServerError(w http.ResponseWriter, r *http.Request, status int, publicMsg string, err error) {
	id := w.Header().Get(RequestIDHeader)
	if id == "" {
		id = RequestIDFrom(r.Context())
	}
	log.Printf("[error] request_id=%s %s %s status=%d msg=%q err=%v", id, r.Method, r.URL.Path, status, publicMsg, err)
}
