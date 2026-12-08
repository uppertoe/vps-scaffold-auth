package session

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef")

func TestSignVerifyRoundTrip(t *testing.T) {
	s := NewSigner(testSecret)
	payload := []byte(`{"hello":"world"}`)
	tok := s.Sign(payload)
	got, err := s.Verify(tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if string(got) != string(payload) {
		t.Errorf("payload = %q, want %q", got, payload)
	}
}

func TestVerifyRejectsTamper(t *testing.T) {
	s := NewSigner(testSecret)
	tok := s.Sign([]byte("payload"))
	// Flip a character in the payload portion.
	bad := []byte(tok)
	bad[0] ^= 0x01
	if _, err := s.Verify(string(bad)); err == nil {
		t.Error("expected error for tampered payload")
	}
	if _, err := s.Verify("nodot"); err == nil {
		t.Error("expected error for token without separator")
	}
	// Different secret must not verify.
	other := NewSigner([]byte("ffffffffffffffffffffffffffffffff"))
	if _, err := other.Verify(tok); err == nil {
		t.Error("expected error verifying with wrong secret")
	}
}

func roundTripCookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			req.AddCookie(c)
		}
	}
	return req
}

func TestSessionIssueAndRead(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	now := time.Unix(1_700_000_000, 0)

	rec := httptest.NewRecorder()
	if err := m.IssueSession(rec, "user@example.com", "user", now); err != nil {
		t.Fatal(err)
	}
	req := roundTripCookie(t, rec, m.SessionName())
	id, ok := m.ReadSession(req, now)
	if !ok {
		t.Fatal("ReadSession returned not-ok")
	}
	if id.Email != "user@example.com" || id.Groups != "user" {
		t.Errorf("identity = %+v", id)
	}
}

func TestSessionExpiry(t *testing.T) {
	m := NewManager(testSecret, time.Minute, time.Second, "", true)
	now := time.Unix(1_700_000_000, 0)
	rec := httptest.NewRecorder()
	_ = m.IssueSession(rec, "a@example.com", "user", now)
	req := roundTripCookie(t, rec, m.SessionName())

	if _, ok := m.ReadSession(req, now.Add(2*time.Minute)); ok {
		t.Error("expected expired session to be rejected")
	}
}

func TestNeedsRenew(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, "", true)
	now := time.Unix(1_700_000_000, 0)
	id := &Identity{Email: "a@example.com", Groups: "user", Iat: now.Unix()}
	if m.NeedsRenew(id, now.Add(10*time.Minute)) {
		t.Error("should not need renew before threshold")
	}
	if !m.NeedsRenew(id, now.Add(31*time.Minute)) {
		t.Error("should need renew after threshold")
	}
}

// A break-glass or smoke session has a short, absolute life: it is never
// renewed, however old, so that it ends when it was meant to.
func TestShortLivedKindsAreNeverRenewed(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, "", true)
	now := time.Unix(1_700_000_000, 0)
	later := now.Add(10 * time.Hour)
	for _, kind := range []string{KindBreakGlass, KindSmoke} {
		id := &Identity{Email: "a@example.com", Groups: "user", Kind: kind, Iat: now.Unix()}
		if m.NeedsRenew(id, later) {
			t.Errorf("a %q session past the renewal threshold was renewed", kind)
		}
	}
	if !m.NeedsRenew(&Identity{Email: "a@example.com", Groups: "user", Iat: now.Unix()}, later) {
		t.Error("an ordinary session past the threshold did not need renewal")
	}
}

func TestStateRoundTrip(t *testing.T) {
	m := NewManager(testSecret, time.Hour, time.Minute, "", true)
	now := time.Unix(1_700_000_000, 0)

	rec := httptest.NewRecorder()
	_ = m.SetState(rec, State{Email: "a@example.com", Redirect: "https://app.example.com/"}, 10*time.Minute, now)
	req := roundTripCookie(t, rec, "__Host-"+StateCookie)
	st, ok := m.ReadState(req, now)
	if !ok || st.Email != "a@example.com" || st.Redirect != "https://app.example.com/" {
		t.Errorf("ReadState = %+v ok=%v", st, ok)
	}
}

// Every token carries the purpose it was minted for, and a reader accepts only
// its own: the state cookie set for anyone who requests a code must never read
// as a session, nor a session as anything else.
func TestTokenPurposeIsBound(t *testing.T) {
	m := NewManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour, 30*time.Minute, "", false)
	now := time.Unix(1_700_000_000, 0)

	rec := httptest.NewRecorder()
	if err := m.SetState(rec, State{Email: "admin@example.com", Redirect: "https://app.example.com/"}, 10*time.Minute, now); err != nil {
		t.Fatal(err)
	}
	state := rec.Result().Cookies()[0].Value

	// State presented under the session cookie's name.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: state})
	if id, ok := m.ReadSession(req, now); ok {
		t.Fatalf("a state token read as a session: %+v", id)
	}
	// And under the offer name.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: OfferCookie, Value: state})
	if _, ok := m.ReadOffer(req, now); ok {
		t.Fatal("a state token read as an offer")
	}

	// The other direction: a real session is not a state cookie.
	rec = httptest.NewRecorder()
	if err := m.IssueSession(rec, "user@example.com", "user", now); err != nil {
		t.Fatal(err)
	}
	sess := rec.Result().Cookies()[0].Value
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: StateCookie, Value: sess})
	if _, ok := m.ReadState(req, now); ok {
		t.Fatal("a session token read as state")
	}
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: sess})
	if _, ok := m.ReadSession(req, now); !ok {
		t.Fatal("a genuine session no longer reads")
	}
}

// A token minted before the purpose field existed carries no typ and is
// refused, so an old cookie cannot be replayed under another name after the
// upgrade. Everyone signs in again once; that is the intended cost.
func TestLegacyUntypedTokenRejected(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	m := NewManager(secret, time.Hour, 30*time.Minute, "", false)
	now := time.Unix(1_700_000_000, 0)
	data, _ := json.Marshal(Identity{Email: "admin@example.com", Groups: "admin", Iat: now.Unix()})
	env, _ := json.Marshal(struct {
		Exp  int64           `json:"exp"`
		Data json.RawMessage `json:"data"`
	}{Exp: now.Add(time.Hour).Unix(), Data: data})
	legacy := NewSigner(secret).Sign(env)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: legacy})
	if _, ok := m.ReadSession(req, now); ok {
		t.Fatal("an untyped legacy token was accepted as a session")
	}
}

// Two cookies by the session's name (one of them planted by another host on
// the cookie domain) are refused rather than the first one being honoured.
func TestDuplicateSessionCookieIsRefused(t *testing.T) {
	m := NewManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour, 30*time.Minute, "", false)
	now := time.Unix(1_700_000_000, 0)
	mint := func(email string) string {
		rec := httptest.NewRecorder()
		if err := m.IssueSession(rec, email, "user", now); err != nil {
			t.Fatal(err)
		}
		return rec.Result().Cookies()[0].Value
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: mint("planted@example.com")})
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: mint("real@example.com")})
	if id, ok := m.ReadSession(req, now); ok {
		t.Fatalf("ambiguous cookie set was honoured as %s", id.Email)
	}
	// A single cookie still reads.
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: mint("real@example.com")})
	if _, ok := m.ReadSession(req, now); !ok {
		t.Fatal("a single genuine session cookie no longer reads")
	}
}

// Under TLS the passkey challenge cookies carry the __Host- prefix, so a
// sibling host cannot plant one; without TLS they cannot (browsers refuse the
// prefix without Secure).
func TestPasskeyChallengeCookiesAreHostPrefixedUnderTLS(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, secure := range []bool{true, false} {
		m := NewManager([]byte("0123456789abcdef0123456789abcdef"), time.Hour, 30*time.Minute, ".example.com", secure)
		for _, reg := range []bool{false, true} {
			rec := httptest.NewRecorder()
			if err := m.SetPasskeyChallenge(rec, reg, PasskeyChallenge{Challenge: []byte("c")}, time.Minute, now); err != nil {
				t.Fatal(err)
			}
			ck := rec.Result().Cookies()[0]
			if got := strings.HasPrefix(ck.Name, "__Host-"); got != secure {
				t.Errorf("secure=%v register=%v: cookie %q", secure, reg, ck.Name)
			}
			if ck.Domain != "" || ck.Path != "/" || ck.Secure != secure {
				t.Errorf("cookie %q: domain %q path %q secure %v", ck.Name, ck.Domain, ck.Path, ck.Secure)
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
			if _, ok := m.ReadPasskeyChallenge(req, reg, now); !ok {
				t.Errorf("challenge %q does not read back", ck.Name)
			}
			if secure {
				// The unprefixed name, which a sibling could set, is ignored.
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.AddCookie(&http.Cookie{Name: strings.TrimPrefix(ck.Name, "__Host-"), Value: ck.Value})
				if _, ok := m.ReadPasskeyChallenge(req, reg, now); ok {
					t.Errorf("an unprefixed %q was read under TLS", ck.Name)
				}
			}
		}
	}
}
