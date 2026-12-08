package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// answer is what a handler says to one request, for comparing a route with
// an unknown path.
type answer struct {
	code     int
	location string
	body     string
}

func ask(h http.Handler, method, path string) answer {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = "10.0.0.1:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return answer{rec.Code, rec.Header().Get("Location"), rec.Body.String()}
}

// answersAsUnknown fails for each path and method that h answers otherwise
// than it answers a path that has never existed.
func answersAsUnknown(t *testing.T, what string, h http.Handler, paths []string) {
	t.Helper()
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		unknown := ask(h, method, "/no-such-path-at-all")
		for _, p := range paths {
			if got := ask(h, method, p); got != unknown {
				t.Errorf("%s: %s %s answered %+v, an unknown path %+v", what, method, p, got, unknown)
			}
		}
	}
}
