package session

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// reqWithCookies builds a request carrying every cookie set on the given recorders.
func reqWithCookies(recs ...*httptest.ResponseRecorder) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/admin/x", nil)
	for _, rec := range recs {
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
	}
	return req
}

func TestCSRFBindingAndExpiry(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, "", true)
	m.Subject = func(r *http.Request, now time.Time) string {
		if id, ok := m.ReadSession(r, now); ok {
			return id.Email
		}
		return ""
	}
	now := time.Unix(1_700_000_000, 0)
	const ttl = 10 * time.Minute

	// Admin A's session, and a CSRF token minted against it.
	sa := httptest.NewRecorder()
	if err := m.IssueSession(sa, "a@example.com", "admin", now); err != nil {
		t.Fatal(err)
	}
	crec := httptest.NewRecorder()
	tok, err := m.EnsureCSRF(crec, reqWithCookies(sa), ttl, now)
	if err != nil {
		t.Fatal(err)
	}

	// Same session, fresh clock → verifies.
	if !m.VerifyCSRF(reqWithCookies(sa, crec), tok, now) {
		t.Error("valid token should verify for the issuing session")
	}
	// Past expiry → rejected (cookie MaxAge alone would not enforce this).
	if m.VerifyCSRF(reqWithCookies(sa, crec), tok, now.Add(ttl+time.Second)) {
		t.Error("expired CSRF token must be rejected")
	}
	// Bound to A, presented under B's session → rejected.
	sb := httptest.NewRecorder()
	if err := m.IssueSession(sb, "b@example.com", "admin", now); err != nil {
		t.Fatal(err)
	}
	if m.VerifyCSRF(reqWithCookies(sb, crec), tok, now) {
		t.Error("CSRF token bound to A must not verify under B's session")
	}
}

// The posted token must be the cookie's own value: the cookie travels with
// any request the browser makes, so a valid cookie with any other posted
// value, a token minted for another browser among them, is refused. The
// mutation catalogue (SM23) found that nothing tested this.
func TestCSRFPostedTokenMustMatchTheCookie(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, "", true)
	now := time.Unix(1_700_000_000, 0)
	const ttl = 10 * time.Minute
	mine := httptest.NewRecorder()
	tok, err := m.EnsureCSRF(mine, httptest.NewRequest(http.MethodGet, "/admin/x", nil), ttl, now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := m.EnsureCSRF(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/admin/x", nil), ttl, now)
	if err != nil {
		t.Fatal(err)
	}
	if !m.VerifyCSRF(reqWithCookies(mine), tok, now) {
		t.Fatal("the cookie's own token does not verify")
	}
	for name, posted := range map[string]string{"another browser's token": other, "a guess": "x" + tok[1:]} {
		if m.VerifyCSRF(reqWithCookies(mine), posted, now) {
			t.Errorf("%s verifies against this browser's cookie", name)
		}
	}
}

// A browser that signs in as someone else is given a new form token: the one
// it holds was minted for the earlier session, and EnsureCSRF hands back a
// token only to the session it is bound to. Were it returned to the new
// session, a token that was in the earlier person's pages would be valid for
// the new one's.
func TestEnsureCSRFMintsAgainWhenTheSessionChanges(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, "", true)
	m.Subject = func(r *http.Request, now time.Time) string {
		if id, ok := m.ReadSession(r, now); ok {
			return id.Email
		}
		return ""
	}
	now := time.Unix(1_700_000_000, 0)
	const ttl = 10 * time.Minute
	sa, sb := httptest.NewRecorder(), httptest.NewRecorder()
	if err := m.IssueSession(sa, "a@example.com", "admin", now); err != nil {
		t.Fatal(err)
	}
	if err := m.IssueSession(sb, "b@example.com", "admin", now); err != nil {
		t.Fatal(err)
	}
	asA := httptest.NewRecorder()
	tokA, err := m.EnsureCSRF(asA, reqWithCookies(sa), ttl, now)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := m.EnsureCSRF(httptest.NewRecorder(), reqWithCookies(sa, asA), ttl, now); err != nil || again != tokA {
		t.Fatalf("the same session was not given its token again: %v", err)
	}
	asB := httptest.NewRecorder()
	tokB, err := m.EnsureCSRF(asB, reqWithCookies(sb, asA), ttl, now)
	if err != nil {
		t.Fatal(err)
	}
	if tokB == tokA {
		t.Fatal("a token bound to A was handed to B's session")
	}
	if m.VerifyCSRF(reqWithCookies(sb, asB), tokA, now) {
		t.Error("a token bound to A verified under B's session")
	}
	if !m.VerifyCSRF(reqWithCookies(sb, asB), tokB, now) {
		t.Error("the token minted for B did not verify under B's session")
	}
}
