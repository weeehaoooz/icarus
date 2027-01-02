package httpx

import (
	"errors"
	"net/http/httptest"
	"testing"
)

func TestWithRequestIDIgnoresClientHeader(t *testing.T) {
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set(RequestIDHeader, "client-chosen")
	w := httptest.NewRecorder()
	r2, id := WithRequestID(w, r)
	if len(id) != 32 || id == "client-chosen" {
		t.Fatalf("want fresh 32-hex id, got %q", id)
	}
	if w.Header().Get(RequestIDHeader) != id || RequestIDFrom(r2.Context()) != id {
		t.Fatalf("id not propagated to header and context")
	}
	body := ErrorBody(w, "internal error")
	if body["error"] != "internal error" || body["request_id"] != id {
		t.Fatalf("bad error body %v", body)
	}
	LogServerError(w, r2, 500, "internal error", errors.New("db exploded")) // must not panic
	if b := ErrorBody(httptest.NewRecorder(), "x"); b["request_id"] != "" {
		t.Fatalf("no id expected without WithRequestID, got %v", b)
	}
}
