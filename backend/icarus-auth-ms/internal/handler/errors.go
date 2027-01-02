package handler

// Security WP6 (F12): request IDs and generic error responses. The shared
// logic is in icarus-common/httpx; these thin methods keep call sites short.
// Internal error details are logged with the request ID and never sent to the
// client: use serverError for any failure that carries an err.

import (
	"net/http"

	"icarus-common/httpx"
)

// writeError writes {"error": message, "request_id": id}.
func (s *HandlerServer) writeError(w http.ResponseWriter, status int, message string) {
	s.respondWithJSON(w, status, httpx.ErrorBody(w, message))
}

// serverError logs err with the request ID, method and path, and responds
// with publicMsg only.
func (s *HandlerServer) serverError(w http.ResponseWriter, r *http.Request, status int, publicMsg string, err error) {
	httpx.LogServerError(w, r, status, publicMsg, err)
	s.writeError(w, status, publicMsg)
}
