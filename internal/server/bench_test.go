package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// The gateway's hot paths, measured in process with the store on a temporary
// SQLite file: /verify for a person, a role guard and a network reader, a
// code request and a code check. Run with -benchmem; docs/benchmarks.md
// records the results and how to reproduce them.

// benchServer is a gateway with a staff domain that holds caffeine's User
// role, one person who also holds its admin role, and a network that holds
// nd's User role.
func benchServer(b *testing.B) (*Server, *captureSender) {
	b.Helper()
	srv, sender := rolesServer(b, "rdh=10.0.0.0/8")
	mustDomainGroup(b, srv, "staff", "example.com")
	mustAssign(b, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(b, srv, store.RoleAssignment{App: "caffeine", Role: "admin", Kind: store.AssignPerson, Ref: "user@example.com", How: store.AssignedByAdmin})
	mustAssign(b, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	return srv, sender
}

// benchVerify runs /verify with the session cookie (if any) and the guard's
// headers, and fails unless every answer is want.
func benchVerify(b *testing.B, srv *Server, ck *http.Cookie, guard map[string]string, want int) {
	h := srv.Handler()
	base := httptest.NewRequest(http.MethodGet, "/verify", nil)
	base.RemoteAddr = "10.0.0.1:1234"
	for k, v := range guard {
		base.Header.Set(k, v)
	}
	if ck != nil {
		base.AddCookie(ck)
	}
	b.ReportAllocs()
	for b.Loop() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, base.Clone(base.Context()))
		if rec.Code != want {
			b.Fatalf("verify answered %d, want %d", rec.Code, want)
		}
	}
}

func BenchmarkVerifyPerson(b *testing.B) {
	srv, _ := benchServer(b)
	c := mintSession(b, srv, session.Identity{Email: "amy@example.com", Groups: "user"}, 24*time.Hour)
	benchVerify(b, srv, c.cookies[session.SessionCookie], roleGuard("caffeine", ""), http.StatusOK)
}

// BenchmarkVerifyPersonDecisionLog is BenchmarkVerifyPerson with the
// decision log on, writing to io.Discard. Run it with -cpu 1 so that the
// writer's work is counted against /verify, as on a server with one CPU.
func BenchmarkVerifyPersonDecisionLog(b *testing.B) {
	srv, _ := benchServer(b)
	srv.decisions = newDecisionLog(subjectKey(srv.cfg.SessionSecret), io.Discard)
	b.Cleanup(srv.FlushDecisions)
	c := mintSession(b, srv, session.Identity{Email: "amy@example.com", Groups: "user"}, 24*time.Hour)
	benchVerify(b, srv, c.cookies[session.SessionCookie], roleGuard("caffeine", ""), http.StatusOK)
}

// BenchmarkVerifyPersonEd25519 is BenchmarkVerifyPerson with
// AUTH_SIGNING_KEY set, so each admission signs Remote-Assertion, as on the
// production servers.
func BenchmarkVerifyPersonEd25519(b *testing.B) {
	srv, _ := benchServer(b)
	srv.signer, _ = assertion.NewSigner(make([]byte, 32), srv.origin)
	c := mintSession(b, srv, session.Identity{Email: "amy@example.com", Groups: "user"}, 24*time.Hour)
	benchVerify(b, srv, c.cookies[session.SessionCookie], roleGuard("caffeine", ""), http.StatusOK)
}

// BenchmarkVerifyPersonBothKeys adds AUTH_SIGNING_KEY_ML_DSA_87: each
// admission also sends the ML-DSA-87 note, from the note cache, which the
// first request fills. Run it beside BenchmarkVerifyPersonEd25519 to see what
// the second assertion costs once cached.
func BenchmarkVerifyPersonBothKeys(b *testing.B) {
	srv, _ := benchServer(b)
	srv.signer, _ = assertion.NewSigner(make([]byte, 32), srv.origin)
	m, _ := assertion.NewMLDSASigner(make([]byte, 32), srv.origin)
	srv.mldsa = assertion.NewNoteCache(m)
	c := mintSession(b, srv, session.Identity{Email: "amy@example.com", Groups: "user"}, 24*time.Hour)
	benchVerify(b, srv, c.cookies[session.SessionCookie], roleGuard("caffeine", ""), http.StatusOK)
}

func BenchmarkVerifyRoleGuard(b *testing.B) {
	srv, _ := benchServer(b)
	c := mintSession(b, srv, session.Identity{Email: "user@example.com", Groups: "user"}, 24*time.Hour)
	benchVerify(b, srv, c.cookies[session.SessionCookie], roleGuard("caffeine", "admin"), http.StatusOK)
}

func BenchmarkVerifyNetworkReader(b *testing.B) {
	srv, _ := benchServer(b)
	benchVerify(b, srv, nil, roleGuard("nd", ""), http.StatusOK)
}

// requestCode posts the email step for addr from a new browser at the i-th
// address, so the per-network limits never stop the loop, and returns the
// browser's cookies.
func requestCode(b *testing.B, h http.Handler, addr string, i int) []*http.Cookie {
	req := httptest.NewRequest(http.MethodPost, "/request", strings.NewReader(url.Values{"email": {addr}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = fmt.Sprintf("192.0.%d.%d:1234", i/250%250, i%250+1)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("request answered %d", rec.Code)
	}
	return rec.Result().Cookies()
}

// BenchmarkRequestCode is the email step: a new browser asks for a code for
// a new staff address. The mail is sent off the request, so it is not timed.
func BenchmarkRequestCode(b *testing.B) {
	srv, _ := benchServer(b)
	h := srv.Handler()
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		i++
		requestCode(b, h, fmt.Sprintf("p%d@example.com", i), i)
	}
}

// BenchmarkCheckCode is the code step: the right code, entered in the browser
// that asked for it, which signs the person in and starts a session. Asking
// for the code is not timed.
func BenchmarkCheckCode(b *testing.B) {
	srv, sender := benchServer(b)
	h := srv.Handler()
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		b.StopTimer()
		i++
		addr := fmt.Sprintf("p%d@example.com", i)
		sender.reset()
		cookies := requestCode(b, h, addr, i)
		code := sender.code()
		if code == "" {
			b.Fatalf("no code for %s", addr)
		}
		req := httptest.NewRequest(http.MethodPost, "/verify-code", strings.NewReader(url.Values{"code": {code}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = fmt.Sprintf("192.0.%d.%d:1234", i/250%250, i%250+1)
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		rec := httptest.NewRecorder()
		b.StartTimer()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			b.Fatalf("verify-code answered %d", rec.Code)
		}
	}
}
