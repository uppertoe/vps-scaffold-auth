//go:build demo

package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Code entry, in the demonstration build, through the handoff: the paths it
// uses (/verify-code, /resend-code) are live there, so their limits are
// tested there too.

// Wrong codes are counted and, past OTP_MAX_ATTEMPTS, the right one is
// refused as well; the session is never started.
func TestDemoWrongCodeLimit(t *testing.T) {
	w := demoSignInWorld(t)
	w.srv.cfg.OTPMaxAttempts = 3
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	_, h := w.handoffFor(t, team, 0, testRD)
	start(c, h, testFrontDesk)
	w.sender.reset()
	w.ownPost(c, "/demo/send", nil)
	otp := w.sender.code()
	wrong := "000000"
	if wrong == otp {
		wrong = "111111"
	}
	for range w.srv.cfg.OTPMaxAttempts {
		w.ownPost(c, "/verify-code", url.Values{"code": {wrong}, "rd": {testRD}})
		if w.personaLive(team.Personas[0].Address) {
			t.Fatal("a wrong code signed in")
		}
	}
	w.ownPost(c, "/verify-code", url.Values{"code": {otp}, "rd": {testRD}})
	if w.personaLive(team.Personas[0].Address) {
		t.Fatal("the right code started a session after the attempts ran out")
	}
}

// "Send a new code" waits out the cooldown: a resend within it sends
// nothing; after it, a new code replaces the old one.
func TestDemoResendCooldown(t *testing.T) {
	w := demoSignInWorld(t)
	w.srv.cfg.OTPResendCooldown = time.Minute
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	_, h := w.handoffFor(t, team, 0, testRD)
	start(c, h, testFrontDesk)
	w.sender.reset()
	w.ownPost(c, "/demo/send", nil)
	first := w.sender.code()
	w.sender.reset()
	w.ownPost(c, "/resend-code", url.Values{"rd": {testRD}})
	select {
	case m := <-w.sender.sent:
		t.Fatalf("a resend within the cooldown sent a code to %s", m.To)
	case <-time.After(50 * time.Millisecond):
	}
	now := w.srv.now().Add(w.srv.cfg.OTPResendCooldown + time.Second)
	w.srv.now = func() time.Time { return now }
	w.ownPost(c, "/resend-code", url.Values{"rd": {testRD}})
	second := w.sender.code()
	if second == "" || second == first {
		t.Fatalf("the resend after the cooldown: %q (first %q)", second, first)
	}
	w.ownPost(c, "/verify-code", url.Values{"code": {first}, "rd": {testRD}})
	if w.personaLive(team.Personas[0].Address) {
		t.Fatal("the replaced code still signs in")
	}
	if rec := w.ownPost(c, "/verify-code", url.Values{"code": {second}, "rd": {testRD}}); rec.Code/100 != 3 {
		t.Errorf("the new code: %d", rec.Code)
	}
}

// The code is good for OTP_TTL and no longer.
func TestDemoCodeExpires(t *testing.T) {
	w := demoSignInWorld(t)
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	_, h := w.handoffFor(t, team, 0, testRD)
	start(c, h, testFrontDesk)
	w.sender.reset()
	w.ownPost(c, "/demo/send", nil)
	otp := w.sender.code()
	later := w.srv.now().Add(w.srv.cfg.OTPTTL + time.Second)
	w.srv.now = func() time.Time { return later }
	w.ownPost(c, "/verify-code", url.Values{"code": {otp}, "rd": {testRD}})
	if w.personaLive(team.Personas[0].Address) {
		t.Error("an expired code signed in")
	}
}

// A persona signed in through the handoff signs out by the same-origin POST,
// and a cross-site one ends nothing.
func TestDemoSignOutIsSameOrigin(t *testing.T) {
	w := demoSignInWorld(t)
	team := w.create(t)
	c := newClient(t, w.srv.Handler())
	w.signInPersona(t, c, team, 0)
	live := func() bool {
		for _, x := range w.srv.live.byID {
			if x.Email == team.Personas[0].Address {
				return true
			}
		}
		return false
	}
	req := newFormRequest("/logout", url.Values{})
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if rec := c.do(req); rec.Code != http.StatusForbidden || !live() {
		t.Errorf("a cross-site sign-out: %d, live %v", rec.Code, live())
	}
	if c.get("/logout", nil); !live() {
		t.Error("a GET signed the persona out")
	}
	w.ownPost(c, "/logout", url.Values{})
	if live() {
		t.Error("the persona's own sign-out did not end the session")
	}
	_ = context.Background
}

func newFormRequest(path string, form url.Values) *http.Request {
	req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "10.0.0.1:1234"
	return req
}

// personaLive reports whether a session of address is live.
func (w *personasWorld) personaLive(address string) bool {
	for _, x := range w.srv.live.byID {
		if x.Email == address {
			return true
		}
	}
	return false
}
