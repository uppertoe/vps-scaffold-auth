package server

import (
	"context"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

// A direct visit (no route requirement) hints the staff domains and derives
// the email placeholder from them, so the bare login page still tells the
// user which domain to use.
func TestDirectVisitHintsConfiguredDomain(t *testing.T) {
	// Standard build only: the demonstration build serves its own /login page.
	standardOnly(t)
	srv, _ := testServerNoStaff(t, nil)
	seedStaff(t, srv, "metrohealth.example")
	c := newClient(t, srv.Handler())
	body := c.get("/login", nil).Body.String()
	if !strings.Contains(body, "This page is for") || !strings.Contains(body, "metrohealth.example") {
		t.Errorf("direct login page did not hint the configured domain:\n%s", body)
	}
	if !strings.Contains(body, `placeholder="you@metrohealth.example"`) {
		t.Errorf("email placeholder not derived from the configured domain:\n%s", body)
	}
}

// A domain-gated route still wins over the configured-domain fallback: the
// route's domain is what's hinted and drives the placeholder.
func TestRouteDomainWinsOverConfiguredFallback(t *testing.T) {
	// Standard build only: the demonstration build serves its own /login page.
	standardOnly(t)
	srv, _ := testServer(t)
	hintDomains(t, srv, "rdh.org.example")
	c := newClient(t, srv.Handler())
	body := c.get("/login?rd=&rqd=rdh.org.example", nil).Body.String()
	if !strings.Contains(body, `placeholder="you@rdh.org.example"`) {
		t.Errorf("placeholder should follow the route requirement, not the staff domains:\n%s", body)
	}
}

// The OTP subject substitutes {brand} (and drops {code} if the template omits
// it), giving a branded subject when a deployment overrides the default.
func TestOTPSubjectBrandedOverride(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.OTPEmailSubject = "Login - {brand}"
	srv.cfg.BrandName = "MDH Operations"
	msg := srv.buildCodeEmailAt(context.Background(), "user@example.com", "123456", srv.publicOrigin(), "", srv.now())
	if msg.Subject != "Login - MDH Operations" {
		t.Errorf("subject = %q, want %q", msg.Subject, "Login - MDH Operations")
	}
}

// The default subject leads with the code (inbox-preview affordance preserved).
func TestOTPSubjectDefaultLeadsWithCode(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.OTPEmailSubject = "{code} is your sign-in code"
	msg := srv.buildCodeEmailAt(context.Background(), "user@example.com", "123456", srv.publicOrigin(), "", srv.now())
	if msg.Subject != "123456 is your sign-in code" {
		t.Errorf("subject = %q, want code-led default", msg.Subject)
	}
}

// An empty/whitespace subject template can never produce a blank Subject header —
// it falls back to the code-led form.
func TestOTPSubjectEmptyFallsBack(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.OTPEmailSubject = "   "
	msg := srv.buildCodeEmailAt(context.Background(), "user@example.com", "123456", srv.publicOrigin(), "", srv.now())
	if msg.Subject != "123456 is your sign-in code" {
		t.Errorf("subject = %q, want code-led fallback", msg.Subject)
	}
}

// The message carries the code and the sign-in origin for the OTP-Token
// header, and the plain text puts the code on its own line.
func TestCodeEmailCarriesTheCode(t *testing.T) {
	srv, _ := testServer(t)
	srv.cfg.BrandName = "RDH Operations"
	msg := srv.buildCodeEmailAt(context.Background(), "user@example.com", "282397", srv.publicOrigin(), "", srv.now())
	if !strings.HasPrefix(msg.Text, "Your sign-in code\n\n282397\n\n") {
		t.Fatalf("text = %q", msg.Text)
	}
	if msg.OTPCode != "282397" || msg.OTPOrigin != "https://auth.example.com" {
		t.Fatalf("OTP fields = %q %q", msg.OTPCode, msg.OTPOrigin)
	}
	if got := email.OTPTokenHeader(msg); got != `"282397"; origin="https://auth.example.com"` {
		t.Fatalf("header = %q", got)
	}
}
