package session

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Under TLS the flow cookies are set under __Host- names, host-only, Secure
// and at Path=/, as a browser requires for the prefix; without TLS they keep
// their plain names, which a browser would otherwise refuse.
func TestFlowCookiesUseHostPrefixUnderTLS(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, secure := range []bool{true, false} {
		m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", secure)
		rec := httptest.NewRecorder()
		if err := m.SetState(rec, State{Email: "a@example.com"}, time.Minute, now); err != nil {
			t.Fatal(err)
		}
		if err := m.SetOffer(rec, Offer{CodeID: 1}, time.Minute, now); err != nil {
			t.Fatal(err)
		}
		if _, err := m.EnsureCSRF(rec, httptest.NewRequest(http.MethodGet, "/", nil), time.Hour, now); err != nil {
			t.Fatal(err)
		}
		names := map[string]bool{}
		for _, c := range rec.Result().Cookies() {
			names[c.Name] = true
			if c.Domain != "" || c.Path != "/" || c.Secure != secure {
				t.Errorf("secure=%v: %s set with Domain %q, Path %q, Secure %v", secure, c.Name, c.Domain, c.Path, c.Secure)
			}
			if strings.HasPrefix(c.Name, "__Host-") != secure {
				t.Errorf("secure=%v: cookie named %s", secure, c.Name)
			}
		}
		if len(names) != 3 {
			t.Errorf("secure=%v: cookies set = %v", secure, names)
		}
	}
}

// flowRequest carries the given cookies in the given order, as a browser
// sends a sibling's Domain cookie beside the gateway's own.
func flowRequest(cookies ...*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// A sibling app on the domain can toss a Domain cookie under a flow cookie's
// old name. It cannot set a __Host- cookie, and the gateway reads the
// __Host- cookie first, so a tossed state, offer or form token never shadows
// the gateway's own, whichever order the browser sends them in.
func TestTossedFlowCookieDoesNotShadowTheHostCookie(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	now := time.Unix(1_700_000_000, 0)
	mint := func(set func(w http.ResponseWriter)) *http.Cookie {
		rec := httptest.NewRecorder()
		set(rec)
		return rec.Result().Cookies()[0]
	}
	own := mint(func(w http.ResponseWriter) { m.SetState(w, State{Email: "owner@example.com"}, time.Minute, now) })
	tossed := mint(func(w http.ResponseWriter) { m.SetState(w, State{Email: "attacker@example.com"}, time.Minute, now) })
	tossed.Name = StateCookie
	for _, order := range [][]*http.Cookie{{tossed, own}, {own, tossed}} {
		if st, ok := m.ReadState(flowRequest(order...), now); !ok || st.Email != "owner@example.com" {
			t.Errorf("state read as %+v, %v; want the owner's", st, ok)
		}
	}

	ownOffer := mint(func(w http.ResponseWriter) { m.SetOffer(w, Offer{CodeID: 1, Label: "own"}, time.Minute, now) })
	tossedOffer := mint(func(w http.ResponseWriter) { m.SetOffer(w, Offer{CodeID: 2, Label: "tossed"}, time.Minute, now) })
	tossedOffer.Name = OfferCookie
	if o, ok := m.ReadOffer(flowRequest(tossedOffer, ownOffer), now); !ok || o.Label != "own" {
		t.Errorf("offer read as %+v, %v; want the gateway's own", o, ok)
	}

	// A form token: the tossed cookie's value, posted with the form, is
	// refused while the gateway's own cookie is present.
	rec := httptest.NewRecorder()
	tok, _ := m.EnsureCSRF(rec, flowRequest(), time.Hour, now)
	ownCSRF := rec.Result().Cookies()[0]
	rec = httptest.NewRecorder()
	other, _ := m.EnsureCSRF(rec, flowRequest(), time.Hour, now)
	tossedCSRF := rec.Result().Cookies()[0]
	tossedCSRF.Name = CSRFCookie
	if m.VerifyCSRF(flowRequest(tossedCSRF, ownCSRF), other, now) {
		t.Error("a tossed form token was accepted beside the gateway's own")
	}
	if !m.VerifyCSRF(flowRequest(tossedCSRF, ownCSRF), tok, now) {
		t.Error("the gateway's own form token was refused beside a tossed one")
	}
	// EnsureCSRF keeps the gateway's own token rather than adopting the
	// tossed one.
	if got, _ := m.EnsureCSRF(httptest.NewRecorder(), flowRequest(tossedCSRF, ownCSRF), time.Hour, now); got != tok {
		t.Error("EnsureCSRF returned the tossed token")
	}
}

// Transitional, until 31 January 2027: a flow cookie set by the release
// before the prefix, under the old name, is still read when there is none
// under the new name, and clearing a flow cookie clears both names.
func TestFlowCookiesReadTheOldNameForOneRelease(t *testing.T) {
	if !legacyFlowNames {
		t.Skip("a demonstration build reads no flow cookie under an old name (TestDemoBuildReadsNoOldFlowName)")
	}
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	now := time.Unix(1_700_000_000, 0)
	rec := httptest.NewRecorder()
	m.SetState(rec, State{Email: "a@example.com"}, time.Minute, now)
	old := rec.Result().Cookies()[0]
	old.Name = StateCookie
	if st, ok := m.ReadState(flowRequest(old), now); !ok || st.Email != "a@example.com" {
		t.Errorf("a state under the old name: %+v, %v", st, ok)
	}
	rec = httptest.NewRecorder()
	m.ClearState(rec)
	cleared := map[string]bool{}
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 {
			cleared[c.Name] = true
		}
	}
	if !cleared["__Host-"+StateCookie] || !cleared[StateCookie] {
		t.Errorf("ClearState cleared %v, want both names", cleared)
	}
}
