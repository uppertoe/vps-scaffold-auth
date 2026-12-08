package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The login page shows the expected domain and carries it as a hidden field.
func TestLoginPageShowsDomainHint(t *testing.T) {
	// Standard build only: the demonstration build serves its own /login page.
	standardOnly(t)
	srv, _ := testServer(t)
	hintDomains(t, srv, "rdh.org.example")
	c := newClient(t, srv.Handler())
	body := c.get("/login?rd=&rqd=rdh.org.example", nil).Body.String()
	if !strings.Contains(body, "rdh.org.example") {
		t.Error("login page does not show the domain hint")
	}
	if !strings.Contains(body, `name="rqd" value="rdh.org.example"`) {
		t.Error("login page does not carry rqd as a hidden field")
	}
}

// A pure domain-gated app declines a non-matching address before sending a
// code, with a clear message — and sends one when the domain matches.
func TestRequestEarlyDeniesDomainMismatch(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	hintDomains(t, srv, "other.com")
	c := newClient(t, srv.Handler())

	// Mismatch: example.com user, app wants other.com -> no code, clear message.
	rec := c.postForm("/request", url.Values{"email": {"user@example.com"}, "rqd": {"other.com"}})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatch status = %d, want 403", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "This app admits only other.com email addresses.") {
		t.Errorf("missing early-deny message:\n%s", rec.Body.String())
	}
	if sender.code() != "" {
		t.Error("a code was sent despite a domain mismatch")
	}

	// Match: a code is sent and the code-entry page is shown.
	sender.reset()
	rec = c.postForm("/request", url.Values{"email": {"user@example.com"}, "rqd": {"example.com"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("matching domain status = %d, want 200", rec.Code)
	}
	if sender.code() == "" {
		t.Error("no code sent for a matching domain")
	}
}

// hintDomains makes the domains an organisation's, as a domain group, so
// that the sign-in page will name them in a hint.
func hintDomains(t *testing.T, srv *Server, domains ...string) {
	t.Helper()
	mustDomainGroup(t, srv, "hint-org", domains...)
	srv.forgetRoles()
}

// The hints ride in the link, which anyone can write. The page names only
// the domains of an organisation in the store, and drops anything else
// without a word, so a crafted link cannot make the page say what it likes.
func TestLoginHintShowsOnlyOrganisationDomains(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	hintDomains(t, srv, "rdh.org.example")
	c := newClient(t, srv.Handler())
	const crafted = "Your account is locked. Call 0400 000 000 to unlock it"
	for name, q := range map[string]url.Values{
		"rqd": {"rqd": {crafted}},
		"rhd": {"rqr": {"1"}, "rhd": {crafted}},
	} {
		body := c.get("/login?"+q.Encode(), nil).Body.String()
		if strings.Contains(body, "Call 0400") || strings.Contains(body, "unlock") {
			t.Errorf("%s: the page shows the link's text:\n%s", name, body)
		}
	}
	body := c.get("/login?rqd="+url.QueryEscape("evil.example rdh.org.example phish.test"), nil).Body.String()
	if !strings.Contains(body, `name="rqd" value="rdh.org.example"`) || strings.Contains(body, "evil.example") || strings.Contains(body, "phish.test") {
		t.Errorf("a mixed hint kept other than the organisation's domain:\n%s", body)
	}
	body = c.get("/login?rqr=1&rhd="+url.QueryEscape("RDH.org.example, evil.example"), nil).Body.String()
	if !strings.Contains(body, "rdh.org.example") || strings.Contains(body, "evil.example") {
		t.Errorf("a role hint kept other than the organisation's domain:\n%s", body)
	}
	// The posted copy is filtered as well: a domain that is no
	// organisation's is not offered back, nor declined on.
	rec := c.postForm("/request", url.Values{"email": {"user@example.com"}, "rqd": {"evil.example"}})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "evil.example") || sender.code() == "" {
		t.Errorf("/request with a crafted rqd = %d:\n%s", rec.Code, rec.Body.String())
	}
}
