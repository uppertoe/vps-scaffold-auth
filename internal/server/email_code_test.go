package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// codeEmailServer is a test server showing times in Melbourne, at 3:10 pm
// there on 6 December 2026 (AEDT, UTC+11), with a ten-minute code.
func codeEmailServer(t *testing.T) (*Server, *captureSender, time.Time) {
	t.Helper()
	srv, sender := testServerWith(t, func(c *config.Config) { c.OTPEmailSubject = "{code} is your sign-in code" })
	loc, err := time.LoadLocation("Australia/Melbourne")
	if err != nil {
		t.Fatal(err)
	}
	srv.loc = loc
	now := time.Date(2026, 12, 6, 4, 10, 0, 0, time.UTC)
	srv.now = func() time.Time { return now }
	srv.cfg.BrandName = "RCH Anaesthesia"
	return srv, sender, now
}

// Every approved sentence is in the HTML and, in the same order, in the plain
// text, with the times in the display timezone: the expiry is the request's
// time plus OTP_TTL, and the device line names the browser.
func TestCodeEmailSentences(t *testing.T) {
	srv, _, now := codeEmailServer(t)
	msg := srv.buildCodeEmailAt(context.Background(), "a@example.com", "482913", srv.publicOrigin(), "Firefox on Mac", now)

	want := []string{
		"Your sign-in code",
		"482913",
		"This code expires at 3:20 pm.",
		"Enter this code only at auth.example.com to finish signing in.",
		"The code was requested from Firefox on Mac at 3:10 pm.",
		"If you did not request it, you can ignore this email, because nobody can sign in without the code.",
		"RCH Anaesthesia · auth.example.com",
	}
	if got := strings.Join(want, "\n\n") + "\n"; msg.Text != got {
		t.Errorf("text =\n%s\nwant\n%s", msg.Text, got)
	}

	h := msg.HTML
	for _, s := range []string{
		">Your sign-in code</h1>",
		"<span>482</span><span style=\"margin-left:.5em;\">913</span>",
		">4 8 2 9 1 3</div>",
		"This code expires at 3:20 pm.",
		"Enter this code only at <b style=\"white-space:nowrap;\">auth.example.com</b> to finish signing in.",
		"The code was requested from Firefox on Mac at 3:10 pm.",
		"If you did not request it, you can ignore this email, because nobody can sign in without the code.",
		"RCH Anaesthesia · auth.example.com</td>",
		">Sign-in</td>",
		"Your sign-in code is 482913. It expires at 3:20 pm.",
	} {
		if !strings.Contains(h, s) {
			t.Errorf("HTML lacks %q", s)
		}
	}
	// The sentences appear in the HTML in the plain text's order.
	last := -1
	for _, s := range want[2:6] {
		i := strings.Index(h, s)
		if s == want[3] {
			i = strings.Index(h, "Enter this code only at")
		}
		if i < last {
			t.Errorf("%q is out of order in the HTML", s)
		}
		last = i
	}
	// The grouped code is hidden from screen readers, which read the spoken one.
	if !strings.Contains(h, `aria-hidden="true"`) {
		t.Error("the grouped code is not aria-hidden")
	}
	for _, gone := range []string{"minutes", "expires in", "<a ", "href="} {
		if strings.Contains(h, gone) || strings.Contains(msg.Text, gone) {
			t.Errorf("email still contains %q", gone)
		}
	}
	if !strings.Contains(h, `content="light dark"`) || !strings.Contains(h, "prefers-color-scheme:dark") || !strings.Contains(h, "supported-color-schemes") {
		t.Error("dark-mode support missing")
	}
	if !strings.Contains(h, "[if mso]") {
		t.Error("MSO conditional comment was stripped: use text/template, not html/template")
	}
	if n := len(h); n > 30*1024 {
		t.Errorf("HTML is %d bytes; it should stay well under Gmail's 102 KB clip", n)
	}
}

// An unknown device leaves the device out of the sentence.
func TestCodeEmailUnknownDevice(t *testing.T) {
	srv, _, now := codeEmailServer(t)
	for _, device := range []string{"", "  "} {
		msg := srv.buildCodeEmailAt(context.Background(), "a@example.com", "482913", srv.publicOrigin(), device, now)
		for _, body := range []string{msg.Text, msg.HTML} {
			if !strings.Contains(body, "The code was requested at 3:10 pm.") || strings.Contains(body, "requested from") {
				t.Errorf("device %q: unknown-device sentence missing", device)
			}
		}
	}
}

// Times are in the display timezone, in "3:04 pm" form, and default to UTC.
func TestCodeEmailTimeFormat(t *testing.T) {
	srv, _, _ := codeEmailServer(t)
	at := time.Date(2026, 6, 1, 23, 5, 0, 0, time.UTC) // AEST, UTC+10: 9:05 am
	if got := srv.clockTime(at); got != "9:05 am" {
		t.Errorf("Melbourne = %q, want 9:05 am", got)
	}
	srv.loc = nil
	if got := srv.clockTime(at); got != "11:05 pm" {
		t.Errorf("UTC = %q, want 11:05 pm", got)
	}
}

// The subject is unchanged: the default leads with the code, and a custom
// subject template is still honoured.
func TestCodeEmailSubjectUnchanged(t *testing.T) {
	srv, _, now := codeEmailServer(t)
	msg := srv.buildCodeEmailAt(context.Background(), "a@example.com", "482913", srv.publicOrigin(), "", now)
	if msg.Subject != "482913 is your sign-in code" {
		t.Errorf("subject = %q", msg.Subject)
	}
	srv.cfg.OTPEmailSubject = "{brand} code {code}"
	msg = srv.buildCodeEmailAt(context.Background(), "a@example.com", "482913", srv.publicOrigin(), "", now)
	if msg.Subject != "RCH Anaesthesia code 482913" {
		t.Errorf("custom subject = %q", msg.Subject)
	}
}

// Every inserted value is escaped: a hostile brand name and user agent reach
// the HTML only as text, and the user agent only as its bounded summary.
func TestCodeEmailEscapesHostileValues(t *testing.T) {
	srv, sender, _ := codeEmailServer(t)
	srv.cfg.BrandName = "<script>alert(\"x\")</script> 'Q'\nBcc: evil@example.org"
	ua := "Mozilla/5.0 (Macintosh) <script>alert('ua')</script>\"\nX-Evil: 1 Firefox/120.0"

	c := newClient(t, srv.Handler())
	c.get("/login", nil)
	form := url.Values{"email": {"user@example.com"}}
	req := httptest.NewRequest(http.MethodPost, "/request", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", ua)
	c.do(req)
	sender.code()
	sender.mu.Lock()
	msg := sender.last
	sender.mu.Unlock()
	if msg == nil {
		t.Fatal("no code email was sent")
	}
	for _, raw := range []string{"<script>", "alert(\"x\")", "'Q'", "X-Evil", "alert('ua')"} {
		if strings.Contains(msg.HTML, raw) {
			t.Errorf("HTML carries %q unescaped", raw)
		}
	}
	if strings.Contains(msg.Text, "X-Evil") || strings.Contains(msg.Text, "alert('ua')") {
		t.Error("the raw user agent reached the plain text")
	}
	if !strings.Contains(msg.HTML, "&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt; &#39;Q&#39;") {
		t.Error("brand name not escaped as expected")
	}
	if !strings.Contains(msg.Text, "The code was requested from Firefox on Mac at 3:10 pm.") {
		t.Errorf("device summary missing from text:\n%s", msg.Text)
	}
	// The brand's initials skip the words that do not start with a letter or
	// digit, leaving the B of Bcc and the E of evil.
	if got := brandInitials(srv.cfg.BrandName); got != "BE" {
		t.Errorf("initials = %q, want BE", got)
	}
}

// The mark is the uploaded logo when it is a PNG or JPEG, with the brand
// name as its alt text, and otherwise the brand name's initials.
func TestCodeEmailMark(t *testing.T) {
	srv, _, now := codeEmailServer(t)
	build := func() string {
		srv.forgetBranding()
		return srv.buildCodeEmailAt(context.Background(), "a@example.com", "482913", srv.publicOrigin(), "", now).HTML
	}
	h := build()
	if strings.Contains(h, "<img") || !strings.Contains(h, ">RA</td>") {
		t.Error("with no logo the mark should be the initials RA")
	}

	if err := srv.store.SetBrandingImage(context.Background(), store.BrandingLogo, testPNG(t, 64, 64, false, 1), "image/png"); err != nil {
		t.Fatal(err)
	}
	h = build()
	if !strings.Contains(h, `<img src="https://auth.example.com/logo.img?v=`) || !strings.Contains(h, `alt="RCH Anaesthesia"`) {
		t.Error("with a logo the mark should be the logo at its public URL")
	}
	if strings.Contains(h, ">RA</td>") {
		t.Error("the initials are shown beside the logo")
	}

	if err := srv.store.SetBrandingImage(context.Background(), store.BrandingLogo, []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`), "image/svg+xml"); err != nil {
		t.Fatal(err)
	}
	if h = build(); strings.Contains(h, "<img") || !strings.Contains(h, ">RA</td>") {
		t.Error("an SVG logo, which Gmail and Outlook do not show, should give way to the initials")
	}

	for name, want := range map[string]string{"RCH Anaesthesia": "RA", "mch": "M", "Royal Children's Hospital": "RC", "": "", "  ": ""} {
		if got := brandInitials(name); got != want {
			t.Errorf("brandInitials(%q) = %q, want %q", name, got, want)
		}
	}
}

// The mark's text contrasts with the accent in light and dark, and the code
// with its panel, for dark, light and mid brand colours.
func TestEmailColoursContrast(t *testing.T) {
	for _, accent := range []string{breakglass.DefaultPalette.Accent, breakglass.DefaultPalette.Header, "#fdb913", "#000000", "#ffffff", "#2563eb"} {
		acc, ink, tint, tintInk := lightEmailColours(accent)
		dacc, dink, dtint, dtintInk := darkEmailColours(accent)
		if c := breakglass.Contrast(acc, ink); c < 4.5 {
			t.Errorf("%s light mark contrast %.1f", accent, c)
		}
		if c := breakglass.Contrast(dacc, dink); c < 4.5 {
			t.Errorf("%s dark mark contrast %.1f", accent, c)
		}
		if c := breakglass.Contrast(dacc, emailDarkCard); c < 3 {
			t.Errorf("%s dark accent on the card %.1f", accent, c)
		}
		if c := breakglass.Contrast(tint, tintInk); c < 7 {
			t.Errorf("%s light code contrast %.1f", accent, c)
		}
		if c := breakglass.Contrast(dtint, dtintInk); c < 7 {
			t.Errorf("%s dark code contrast %.1f", accent, c)
		}
	}
}

// The personal notices share the layout: the brand strip and row and the
// footer, in light and dark, with their wording unchanged.
func TestPasskeyNoticeSharesLayout(t *testing.T) {
	srv, _, now := codeEmailServer(t)
	msg := srv.passkeyAddedEmail("a@example.com", "", now)
	for _, s := range []string{
		">A passkey has been added to your account</h1>",
		"If you added this passkey, there is nothing more to do.",
		">RA</td>",
		"prefers-color-scheme:dark",
		">RCH Anaesthesia</td>",
		">Your passkeys</a>",
	} {
		if !strings.Contains(msg.HTML, s) {
			t.Errorf("notice HTML lacks %q", s)
		}
	}
	if strings.Contains(msg.HTML, ">Sign-in</td>") {
		t.Error("the notice carries the code email's label")
	}
}

// A User-Agent padded far past any real browser's is read only at its start,
// so it summarises as quickly as an ordinary one and as the same device.
func TestDeviceSummaryReadsOnlyTheStart(t *testing.T) {
	real := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:160.0) Gecko/20100101 Firefox/160.0"
	padded := real + strings.Repeat(" ", maxUASummary) + strings.Repeat(" iPhone Android Edg/1 Chrome/1", 40000)
	if got, want := deviceSummary(padded), deviceSummary(real); got != want {
		t.Errorf("padded summary = %q, want %q", got, want)
	}
}
