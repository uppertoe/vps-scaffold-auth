package server

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Every page with a code field loads /code.js, which the page's
// Content-Security-Policy allows from this host only; the field says how
// long the code is. A page without one loads no script.
func TestCodePagesLoadTheCodeScript(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	rec := c.postForm("/request", url.Values{"email": {"user@example.com"}})
	body := rec.Body.String()
	if !strings.Contains(body, `<script src="/code.js" defer></script>`) {
		t.Error("the code page does not load /code.js")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.HasSuffix(csp, "; script-src https://auth.example.com/code.js") {
		t.Errorf("the code page's policy = %q, want exactly /code.js", csp)
	}
	if !strings.Contains(body, `data-length="6"`) || !strings.Contains(body, `data-busy="Verifying…"`) {
		t.Error("the code field does not say its length or its busy label")
	}
	sender.code()

	// The script itself.
	js := c.get("/code.js", nil)
	if js.Code != http.StatusOK || !strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") || !strings.Contains(js.Body.String(), "one-time-code") {
		t.Errorf("/code.js = %d %q", js.Code, js.Header().Get("Content-Type"))
	}

	// The sign-in page, with passkeys off, runs no script at all.
	login := newClient(t, srv.Handler()).get("/login", nil)
	if strings.Contains(login.Body.String(), "<script") || strings.Contains(login.Header().Get("Content-Security-Policy"), "script-src") {
		t.Error("the sign-in page loads a script")
	}
}

// The code page reads the same for an address that may sign in and one that
// may not: it says a code was emailed, and what to do if none arrives.
func TestCodePageWording(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	for _, addr := range []string{"user@example.com", "stranger@elsewhere.org"} {
		body := newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {addr}}).Body.String()
		for _, want := range []string{
			`<p class="sub">We have emailed a sign-in code to <strong>` + addr + `</strong>. Enter the code below.</p>`,
			`<p class="sub">If no email arrives within a few minutes, check the address, then try again.</p>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the code page lacks %s", addr, want)
			}
		}
	}
	sender.reset()
}

// A refused code marks the field as invalid and ties it to the message, so a
// screen reader reads the message with the field.
func TestWrongCodeMarksTheField(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"user@example.com"}})
	code := sender.code()
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	body := c.postForm("/verify-code", url.Values{"code": {wrong}}).Body.String()
	if !strings.Contains(body, `<div class="err" id="code-error">`) ||
		!strings.Contains(body, `aria-invalid="true" aria-describedby="code-error" data-error-id="code-error"`) {
		t.Errorf("the refused code's page does not tie the message to the field:\n%s", body)
	}
}

var resendButton = regexp.MustCompile(`<button type="submit" class="linkbtn"([^>]*)>([^<]*)</button>`)

func resendState(t *testing.T, body string) (attrs, label string) {
	t.Helper()
	m := resendButton.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no Send a new code button:\n%s", body)
	}
	return m[1], m[2]
}

// "Send a new code" waits out the resend cooldown, counting it down, and then
// sends a new code to the address in the sign-in state, which works; the old
// one no longer does. Pressed early, it sends nothing.
func TestSendANewCode(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.OTPResendCooldown = time.Minute
	start := time.Now()
	srv.now = func() time.Time { return start }
	c := newClient(t, srv.Handler())
	rec := c.postForm("/request", url.Values{"email": {"user@example.com"}})
	first := sender.code()
	attrs, label := resendState(t, rec.Body.String())
	wait := int(srv.cfg.OTPResendCooldown.Seconds())
	if !strings.Contains(attrs, " disabled") || !strings.Contains(attrs, `data-wait="`+itoa(wait)+`"`) ||
		!strings.Contains(attrs, `data-waiting="Send a new code in %d s"`) || label != "Send a new code in "+itoa(wait)+" s" {
		t.Errorf("fresh code: button %q %q, want disabled with the whole wait", attrs, label)
	}

	// Pressed early (the button is disabled, but a crafted post): nothing.
	srv.now = func() time.Time { return start.Add(20 * time.Second) }
	sender.reset()
	early := c.postForm("/resend-code", url.Values{})
	if !noEmailSent(sender) {
		t.Error("an early press sent a code")
	}
	if strings.Contains(early.Body.String(), "We have sent a new code") {
		t.Error("an early press said a code was sent")
	}
	if _, label := resendState(t, early.Body.String()); label != "Send a new code in "+itoa(wait-20)+" s" {
		t.Errorf("early press label = %q, want the time left", label)
	}

	// After the cooldown: a new code, said so, and it works.
	srv.now = func() time.Time { return start.Add(srv.cfg.OTPResendCooldown + time.Second) }
	sender.reset()
	again := c.postForm("/resend-code", url.Values{})
	second := sender.code()
	if second == "" {
		t.Fatal("no new code was sent")
	}
	if !strings.Contains(again.Body.String(), `<div class="ok" role="status">We have sent a new code to <strong>user@example.com</strong>.</div>`) {
		t.Errorf("the page does not say a new code was sent:\n%s", again.Body.String())
	}
	if attrs, label := resendState(t, again.Body.String()); !strings.Contains(attrs, " disabled") || label != "Send a new code in "+itoa(wait)+" s" {
		t.Errorf("after a resend: %q %q, want the whole wait again", attrs, label)
	}
	if first != second {
		if rec := c.postForm("/verify-code", url.Values{"code": {first}}); rec.Code == http.StatusFound {
			t.Error("the replaced code still signs in")
		}
	}
	if rec := c.postForm("/verify-code", url.Values{"code": {second}}); rec.Code != http.StatusFound {
		t.Errorf("the new code = %d, want a sign-in", rec.Code)
	}
}

// Without a sign-in under way, Send a new code goes back to the sign-in page
// and sends nothing; the address is never read from the form.
func TestSendANewCodeNeedsTheSignInState(t *testing.T) {
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	rec := c.postForm("/resend-code", url.Values{"email": {"victim@example.com"}})
	if rec.Code != http.StatusSeeOther || !strings.HasSuffix(rec.Header().Get("Location"), "/login") {
		t.Errorf("no state: %d %q, want 303 to /login", rec.Code, rec.Header().Get("Location"))
	}
	if !noEmailSent(sender) {
		t.Error("a code was sent without a sign-in under way")
	}
}

// The wait and the wording are the same whether or not the address may sign
// in, so the page tells nobody who can.
func TestSendANewCodeLeaksNothing(t *testing.T) {
	srv, sender := testServer(t)
	srv.cfg.OTPResendCooldown = time.Minute
	start := time.Now()
	pages := map[string]string{}
	for _, addr := range []string{"user@example.com", "stranger@elsewhere.org"} {
		srv.now = func() time.Time { return start }
		c := newClient(t, srv.Handler())
		first := c.postForm("/request", url.Values{"email": {addr}}).Body.String()
		srv.now = func() time.Time { return start.Add(srv.cfg.OTPResendCooldown + time.Second) }
		second := c.postForm("/resend-code", url.Values{}).Body.String()
		pages[addr] = strings.ReplaceAll(first+second, addr, "ADDR")
	}
	sender.reset()
	if pages["user@example.com"] != pages["stranger@elsewhere.org"] {
		t.Error("the code pages differ between an address that may sign in and one that may not")
	}
}

// Another browser asking for the same address mid-cooldown is shown its own
// whole wait, not the time left on the code someone else asked for, so it
// cannot tell that anyone is signing in.
func TestSendANewCodeIsNotAnActivityOracle(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	srv.cfg.OTPResendCooldown = time.Minute
	start := time.Now()
	srv.now = func() time.Time { return start }
	owner, other := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	owner.postForm("/request", url.Values{"email": {"user@example.com"}})
	sender.code()
	srv.now = func() time.Time { return start.Add(25 * time.Second) }
	body := other.postForm("/request", url.Values{"email": {"user@example.com"}}).Body.String()
	if _, label := resendState(t, body); label != "Send a new code in 60 s" {
		t.Errorf("the second browser is shown %q, want its own whole wait", label)
	}
	// The owner's own wait is unchanged by the other request.
	wrong := owner.postForm("/verify-code", url.Values{"code": {"000000"}}).Body.String()
	if _, label := resendState(t, wrong); label != "Send a new code in 35 s" {
		t.Errorf("the owner is shown %q, want the 35 s left on their own request", label)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// A page that runs both scripts (the admin door with passkeys on) names both
// in its policy, and loads both; a page with neither names none.
func TestPageScriptsNameEachScript(t *testing.T) {
	srv, _ := testServer(t)
	cases := []struct {
		data pageData
		want string
	}{
		{pageData{}, ""},
		{pageData{PasskeyScript: true}, "https://auth.example.com/passkey.js"},
		{pageData{CodeScript: true}, "https://auth.example.com/code.js"},
		{pageData{PasskeyScript: true, CodeScript: true}, "https://auth.example.com/passkey.js https://auth.example.com/code.js"},
	}
	for _, c := range cases {
		if got := srv.pageScripts(c.data); got != c.want {
			t.Errorf("pageScripts(%+v) = %q, want %q", c.data, got, c.want)
		}
	}
	var b strings.Builder
	if err := srv.pages["totp"].ExecuteTemplate(&b, "base", pageData{PasskeyScript: true, CodeScript: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `<script src="/passkey.js" defer></script>`) || !strings.Contains(b.String(), `<script src="/code.js" defer></script>`) {
		t.Error("a page with both scripts does not load both")
	}
}
