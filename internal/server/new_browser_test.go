package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// onClock sets srv's clock to *at, which the test moves on. The notice's own
// goroutine never reads the clock, so moving it between requests is safe.
func onClock(srv *Server, at *time.Time) { srv.now = func() time.Time { return *at } }

// newBrowserNotices are the new-browser notices sent to addr so far.
func newBrowserNotices(t *testing.T, srv *Server, sender *captureSender, addr string) []email.Message {
	t.Helper()
	waitForMail(t, srv)
	sender.mu.Lock()
	defer sender.mu.Unlock()
	var out []email.Message
	for _, m := range sender.notices {
		if m.To == addr && m.Subject == msgNewBrowserSubject {
			out = append(out, m)
		}
	}
	return out
}

// codeSignIn signs addr in with an emailed code on c, the browser sending
// hdr with each request, and fails the test unless a session results.
func codeSignIn(t *testing.T, c *client, sender *captureSender, addr string, hdr map[string]string) {
	t.Helper()
	sender.reset()
	c.postWith("/request", url.Values{"email": {addr}}, hdr)
	code := sender.code()
	if code == "" {
		t.Fatalf("no code sent to %s", addr)
	}
	if rec := c.postWith("/verify-code", url.Values{"code": {code}}, hdr); rec.Code != http.StatusFound || c.cookies[session.SessionCookie] == nil {
		t.Fatalf("%s: verify-code = %d, no session", addr, rec.Code)
	}
}

// A person's sign-in from a browser that has not signed in with the address
// is notified, with the approved wording, the device and how they signed in;
// their first sign-in ever, and a browser that has signed in before, are not.
func TestNewBrowserNoticeAfterACode(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	const addr = "user@example.com"

	first := newClient(t, srv.Handler())
	codeSignIn(t, first, sender, addr, nil)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 0 {
		t.Fatalf("the address's first sign-in sent %d notices", len(n))
	}
	at = at.Add(time.Minute)
	codeSignIn(t, first, sender, addr, nil)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 0 {
		t.Fatalf("a browser that had signed in before sent %d notices", len(n))
	}

	at = at.Add(time.Minute)
	codeSignIn(t, newClient(t, srv.Handler()), sender, addr, phone)
	got := newBrowserNotices(t, srv, sender, addr)
	if len(got) != 1 {
		t.Fatalf("a new browser sent %d notices, want 1", len(got))
	}
	want := "A new browser signed in to your account at auth.example.com on 7 December 2026 at 10:02 am, on Safari on iPhone, with a code sent to this address.\n\n" +
		"If you signed in, there is nothing more to do.\n\n" +
		"If you did not sign in, open Your sessions, sign out on every other device, then contact an administrator for assistance.\n\n" +
		"Your sessions: https://auth.example.com/sessions\n"
	if got[0].Text != want {
		t.Errorf("text = %q\nwant  %q", got[0].Text, want)
	}
	if !strings.Contains(got[0].HTML, `href="https://auth.example.com/sessions"`) || !strings.Contains(got[0].HTML, ">Your sessions</a>") {
		t.Errorf("the HTML has no Your sessions button:\n%s", got[0].HTML)
	}
}

// Without a device summary, ", on <device>" is left out, as in the passkey
// notices.
func TestNewBrowserNoticeWithoutADevice(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	codeSignIn(t, newClient(t, srv.Handler()), sender, "user@example.com", nil)
	at = at.Add(time.Minute)
	codeSignIn(t, newClient(t, srv.Handler()), sender, "user@example.com", nil)
	got := newBrowserNotices(t, srv, sender, "user@example.com")
	if len(got) != 1 || !strings.HasPrefix(got[0].Text, "A new browser signed in to your account at auth.example.com on 7 December 2026 at 10:01 am, with a code sent to this address.\n") {
		t.Fatalf("notices = %+v", got)
	}
}

// A passkey sign-in on a new browser says so.
func TestNewBrowserNoticeAfterAPasskey(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	at := time.Now().Truncate(time.Second)
	onClock(srv, &at)
	const addr = "user@example.com"
	a, _ := addPasskeyFromPage(t, srv, sender, addr)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 0 {
		t.Fatalf("the first sign-in sent %d notices", len(n))
	}
	at = at.Add(time.Minute)
	if _, rec := passkeySignIn(t, srv, a, ""); rec.Code >= 400 {
		t.Fatalf("passkey sign-in = %d", rec.Code)
	}
	got := newBrowserNotices(t, srv, sender, addr)
	if len(got) != 1 {
		t.Fatalf("a passkey sign-in on a new browser sent %d notices, want 1", len(got))
	}
	line, _, _ := strings.Cut(got[0].Text, "\n")
	if !strings.HasSuffix(line, ", on Safari on iPhone, with a passkey.") || strings.Contains(line, "code") {
		t.Errorf("first line = %q", line)
	}
}

// Accepting an invitation is a sign-in with a code: an address that had
// signed in before is notified when it accepts on a new browser.
func TestNewBrowserNoticeOnAnInvitation(t *testing.T) {
	// Standard build only: invitations are closed in the demonstration build.
	standardOnly(t)
	srv, sender, ml, c := inviteAdmin(t)
	at := time.Now().Truncate(time.Second)
	onClock(srv, &at)
	const addr = "k.lee@metro.example"
	if err := srv.store.RecordAuthEvent(context.Background(), store.AuthEvent{
		Email: addr, EventType: store.AuthEventLogin, Outcome: store.AuthOutcomeOK, CreatedAt: at.Add(-48 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	invite(t, c, adminInviteForm(addr))
	mail := ml.waitFor(1, invitationsTo(addr))
	if len(mail) != 1 {
		t.Fatal("no invitation was sent")
	}
	token := strings.TrimPrefix(inviteLinkIn(t, mail[0]), "/invite/")
	at = at.Add(time.Minute)
	p := newClient(t, srv.Handler())
	sender.reset()
	p.postForm("/invite/send", url.Values{"token": {token}})
	if rec := p.postForm("/verify-code", url.Values{"code": {sender.code()}}); rec.Code != http.StatusFound || p.cookies[session.SessionCookie] == nil {
		t.Fatalf("accepting the invitation = %d", rec.Code)
	}
	got := ml.waitFor(1, func(m email.Message) bool { return m.To == addr && m.Subject == msgNewBrowserSubject })
	if len(got) != 1 || !strings.Contains(got[0].Text, ", with a code sent to this address.") {
		t.Fatalf("notices after the invitation = %+v", got)
	}
}

// A guest's sign-in, however many browsers it comes from, is never notified.
func TestNewBrowserNoticeLeavesOutGuests(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := guestServer(t)
	at := time.Now().Truncate(time.Second)
	onClock(srv, &at)
	const addr = "stranger@elsewhere.example"
	for i := 0; i < 3; i++ {
		loginGuest(t, newClient(t, srv.Handler()), sender, addr)
		at = at.Add(time.Minute)
	}
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 0 {
		t.Fatalf("a guest was sent %d new-browser notices", len(n))
	}
}

// A card's session is never notified: it has no address to tell.
func TestNewBrowserNoticeLeavesOutCards(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Now().Truncate(time.Second)
	onClock(srv, &at)
	token := mintCardAs(t, srv, "Warehouse", staffHarnessApp, "user")
	for i := 0; i < 2; i++ {
		if rec := newClient(t, srv.Handler()).scan(token); rec.Code >= 400 {
			t.Fatalf("scan = %d", rec.Code)
		}
		at = at.Add(time.Minute)
	}
	waitForMail(t, srv)
	sender.mu.Lock()
	defer sender.mu.Unlock()
	for _, m := range sender.notices {
		if m.Subject == msgNewBrowserSubject {
			t.Fatalf("a card scan sent a new-browser notice to %s", m.To)
		}
	}
}

// At most one notice goes to an address each day in the display time zone,
// counted in the database: a new Server on the same database sends no second
// one that day, and the next day sends again. Another address is unaffected.
func TestNewBrowserNoticeOncePerDayAcrossARestart(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 9, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	const addr, other = "user@example.com", "other@example.com"
	for _, a := range []string{addr, other} {
		codeSignIn(t, newClient(t, srv.Handler()), sender, a, nil)
	}
	at = at.Add(time.Minute)
	codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil)
	at = at.Add(time.Hour)
	codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 1 {
		t.Fatalf("two new browsers on one day sent %d notices, want 1", len(n))
	}

	again, err := New(srv.cfg, srv.store, sender)
	if err != nil {
		t.Fatal(err)
	}
	again.guestsReleasedAt = time.Time{}
	onClock(again, &at)
	at = time.Date(2026, 12, 7, 23, 59, 0, 0, srv.loc)
	codeSignIn(t, newClient(t, again.Handler()), sender, addr, nil)
	if n := newBrowserNotices(t, again, sender, addr); len(n) != 1 {
		t.Fatalf("after a restart the same day: %d notices, want 1", len(n))
	}
	// The other address's day is its own.
	codeSignIn(t, newClient(t, again.Handler()), sender, other, nil)
	if n := newBrowserNotices(t, again, sender, other); len(n) != 1 {
		t.Fatalf("another address: %d notices, want 1", len(n))
	}
	at = time.Date(2026, 12, 8, 0, 1, 0, 0, srv.loc)
	codeSignIn(t, newClient(t, again.Handler()), sender, addr, nil)
	if n := newBrowserNotices(t, again, sender, addr); len(n) != 2 {
		t.Fatalf("the next day: %d notices, want 2", len(n))
	}
}

// failingSender refuses, or holds until released, the new-browser notice,
// and passes every other message to the capture sender.
type failingSender struct {
	*captureSender
	mu      sync.Mutex
	refuse  bool
	hold    chan struct{}
	refused int
}

func (f *failingSender) Send(ctx context.Context, m email.Message) error {
	if m.Subject == msgNewBrowserSubject {
		f.mu.Lock()
		refuse, hold := f.refuse, f.hold
		if refuse {
			f.refused++
		}
		f.mu.Unlock()
		if refuse {
			return errors.New("relay refused")
		}
		if hold != nil {
			<-hold
		}
	}
	return f.captureSender.Send(ctx, m)
}

// A refused or slow notice neither fails nor delays the sign-in, and a
// refused one is forgotten, so a later sign-in that day sends it.
func TestNewBrowserNoticeFailureDoesNotAffectSignIn(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	fs := &failingSender{captureSender: sender, refuse: true}
	srv.sender = fs
	const addr = "user@example.com"
	codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil)
	at = at.Add(time.Minute)
	codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil) // signs in although the relay refuses
	waitForMail(t, srv)
	fs.mu.Lock()
	refused := fs.refused
	fs.refuse = false
	fs.hold = make(chan struct{})
	fs.mu.Unlock()
	if refused != 1 || len(newBrowserNotices(t, srv, sender, addr)) != 0 {
		t.Fatalf("refused = %d", refused)
	}

	// The relay now holds the notice: the sign-in is answered meanwhile.
	at = at.Add(time.Minute)
	c := newClient(t, srv.Handler())
	sender.reset()
	c.postForm("/request", url.Values{"email": {addr}})
	code := sender.code()
	answered := make(chan int, 1)
	go func() { answered <- c.postForm("/verify-code", url.Values{"code": {code}}).Code }()
	select {
	case got := <-answered:
		if got != http.StatusFound || c.cookies[session.SessionCookie] == nil {
			t.Fatalf("sign-in while the notice is held = %d", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the sign-in waited for the notice")
	}
	close(fs.hold)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 1 {
		t.Fatalf("after the refusal was forgotten: %d notices, want 1", len(n))
	}
}

// failingMarks is a store whose new-browser day cannot be written.
type failingMarks struct{ store.Store }

func (failingMarks) MarkNewBrowserNotice(context.Context, string, string) (bool, error) {
	return false, errors.New("database is locked")
}

// A store that cannot record the day sends nothing and fails no sign-in.
func TestNewBrowserNoticeStoreFailureDoesNotAffectSignIn(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	srv.store = failingMarks{srv.store}
	codeSignIn(t, newClient(t, srv.Handler()), sender, "user@example.com", nil)
	at = at.Add(time.Minute)
	codeSignIn(t, newClient(t, srv.Handler()), sender, "user@example.com", nil)
	if n := newBrowserNotices(t, srv, sender, "user@example.com"); len(n) != 0 {
		t.Fatalf("notices = %d, want 0", len(n))
	}
}

// The device summary and the brand are escaped in the HTML, and the
// subject is the approved constant whatever the request carried.
func TestNewBrowserNoticeEscapes(t *testing.T) {
	srv, _ := testServerWith(t, func(c *config.Config) { c.BrandName = `<b>RDH</b> & co` })
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	m := srv.newBrowserEmail("user@example.com", `<img src=x onerror=alert(1)>"`, true, now)
	if strings.Contains(m.HTML, "<img") || strings.Contains(m.HTML, "<b>RDH") {
		t.Fatalf("unescaped value in the HTML:\n%s", m.HTML)
	}
	if !strings.Contains(m.HTML, "on &lt;img src=x onerror=alert(1)&gt;&#34;, with a passkey.") || !strings.Contains(m.HTML, "&lt;b&gt;RDH&lt;/b&gt; &amp; co") {
		t.Fatalf("escaped values missing:\n%s", m.HTML)
	}
	if m.Subject != msgNewBrowserSubject || strings.ContainsAny(m.Subject, "\r\n") {
		t.Fatalf("subject = %q", m.Subject)
	}
}

// An administrator's removal of a person's passkeys tells the person, with
// the approved wording; a removal that found none sends nothing.
func TestAdminRemovingPasskeysNotifies(t *testing.T) {
	// Standard build only: passkeys are closed in the demonstration build.
	standardOnly(t)
	srv, sender := pkServer(t, nil)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	const addr = "user@example.com"
	storePasskey(t, srv, addr)
	storePasskey(t, srv, addr)
	adminRemovesPasskeys(t, srv, sender, addr)
	adminRemovesPasskeys(t, srv, sender, "nobody@example.com")
	waitForMail(t, srv)
	sender.mu.Lock()
	defer sender.mu.Unlock()
	var got []email.Message
	for _, m := range sender.notices {
		if m.Subject == msgPkAdminRemovedSubject {
			got = append(got, m)
		}
	}
	if len(got) != 1 || got[0].To != addr {
		t.Fatalf("notices = %+v, want one to %s", got, addr)
	}
	stamp := srv.noticeStamp(srv.now())
	want := "An administrator removed every passkey from your account at auth.example.com on " + stamp + ".\n\n" +
		"You can still sign in with a code sent to this address, then add a new passkey on Your passkeys.\n\n" +
		"If you did not ask for your passkeys to be removed, you can contact an administrator for assistance.\n\n" +
		"Your passkeys: https://auth.example.com/passkeys\n"
	if got[0].Text != want {
		t.Errorf("text = %q\nwant  %q", got[0].Text, want)
	}
	if !strings.Contains(got[0].HTML, `href="https://auth.example.com/passkeys"`) {
		t.Errorf("no Your passkeys button:\n%s", got[0].HTML)
	}
}

// The administrators' email about a card's use has the approved wording: the
// card, the outcome in words, the device's short form ("Unknown device"
// without one), the address and the local time, the same facts in the plain
// text, and every value escaped in the HTML.
func TestCardUseEmail(t *testing.T) {
	srv, _ := testServer(t)
	at := time.Date(2026, 12, 7, 15, 4, 0, 0, srv.loc)
	compose := srv.breakGlassUseEmail(srv.publicOrigin())
	subject, text, body := compose(breakglass.UseEvent{Label: "Theatre 4", Outcome: store.OutcomeGranted, ClientIP: "10.20.30.40", UserAgent: iphoneUA, Time: at.UTC()})
	want := "The break-glass card for Theatre 4 was scanned on 7 December 2026 at 3:04 pm.\n\n" +
		"Card: Theatre 4\nOutcome: Access granted\nDevice: Safari on iPhone\nAddress: 10.20.30.40\nTime: 7 December 2026 at 3:04 pm\n"
	if subject != "The break-glass card for Theatre 4 was used" || text != want {
		t.Fatalf("subject %q\ntext %q\nwant %q", subject, text, want)
	}
	if strings.Contains(body, "Mozilla") || !strings.Contains(body, ">Safari on iPhone</td>") || !strings.Contains(body, ">Access granted</td>") {
		t.Fatalf("HTML facts wrong:\n%s", body)
	}
	_, text, body = compose(breakglass.UseEvent{Label: `<b>Lab</b> & "1"`, Outcome: store.OutcomeRevoked, ClientIP: "10.0.0.1", Time: at})
	if !strings.Contains(text, "Outcome: Access refused\nDevice: Unknown device\n") {
		t.Fatalf("text = %q", text)
	}
	if strings.Contains(body, "<b>Lab") || !strings.Contains(body, "&lt;b&gt;Lab&lt;/b&gt; &amp; &#34;1&#34;") {
		t.Fatalf("label not escaped:\n%s", body)
	}
}

// signedOutLater is c after the session and the 30-day known-device entry
// have lapsed, as they have when a person comes back after weeks away: only
// the 400-day seen-browser cookie is left.
func signedOutLater(srv *Server, c *client) *client {
	delete(c.cookies, session.SessionCookie)
	delete(c.cookies, srv.knownDeviceName())
	return c
}

// A person's own browser is remembered far longer than the session cap and
// the known-device throttle: signing in again on it after 31, 90 and 365
// days, with the session renewed in between, sends no notice. A new browser
// still gets one.
func TestNewBrowserNoticeRemembersTheBrowserForMonths(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) { c.SessionRememberTTL = 30 * 24 * time.Hour })
	at := time.Date(2026, 1, 5, 9, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	const addr = "user@example.com"
	guard := anyGuard(t, srv)
	mine := newClient(t, srv.Handler())
	signIn := func() {
		t.Helper()
		sender.reset()
		mine.postForm("/request", url.Values{"email": {addr}, "remember": {"1"}})
		if rec := mine.postForm("/verify-code", url.Values{"code": {sender.code()}}); rec.Code != http.StatusFound {
			t.Fatalf("sign-in = %d", rec.Code)
		}
	}
	signIn()
	for _, gap := range []int{31, 90, 365} {
		// The session is renewed weekly while it lasts, then lapses.
		elapsed := 0
		for elapsed+7 < 28 && elapsed+7 < gap {
			elapsed += 7
			at = at.Add(7 * 24 * time.Hour)
			if rec := mine.get("/verify", guard); rec.Code != http.StatusOK {
				t.Fatalf("renewal on day %d = %d", elapsed, rec.Code)
			}
		}
		at = at.Add(time.Duration(gap-elapsed) * 24 * time.Hour)
		signedOutLater(srv, mine)
		signIn()
		if n := newBrowserNotices(t, srv, sender, addr); len(n) != 0 {
			t.Fatalf("after %d days on the same browser: %d notices, want 0", gap, len(n))
		}
	}
	at = at.Add(time.Hour)
	codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 1 {
		t.Fatalf("a new browser: %d notices, want 1", len(n))
	}
}

// A shared computer that ten people sign in on is remembered for each of
// them: after the first time, none is told the browser is new.
func TestNewBrowserNoticeSharedBrowser(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 8, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	var people []string
	for i := 0; i < 10; i++ {
		addr := fmt.Sprintf("person%d@example.com", i)
		people = append(people, addr)
		codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil) // their own phone, first
	}
	ward := newClient(t, srv.Handler())
	for day := 1; day <= 3; day++ {
		at = time.Date(2026, 12, 7+day, 8, 0, 0, 0, srv.loc)
		for _, addr := range people {
			at = at.Add(time.Minute)
			codeSignIn(t, signedOutLater(srv, ward), sender, addr, nil)
		}
	}
	for _, addr := range people {
		if n := newBrowserNotices(t, srv, sender, addr); len(n) != 1 {
			t.Errorf("%s: %d notices, want only the first time on the ward computer", addr, len(n))
		}
	}
}

// A forged or tampered seen-browser cookie vouches for nothing: an entry for
// another address, one changed by a character, one made with another key,
// and one that is not an entry at all each leave the notice to be sent.
func TestNewBrowserNoticeIgnoresForgedCookies(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 8, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	other, _ := testServerWith(t, func(c *config.Config) { c.SessionSecret = []byte("another secret, another key, 32b") })
	cases := map[string]func(addr string) string{
		"another address": func(string) string { return srv.seenBrowserEntry("someone.else@example.com") },
		"tampered": func(addr string) string {
			e := []byte(srv.seenBrowserEntry(addr))
			if e[0] == 'A' {
				e[0] = 'B'
			} else {
				e[0] = 'A'
			}
			return string(e)
		},
		"another key":  func(addr string) string { return other.seenBrowserEntry(addr) },
		"not an entry": func(addr string) string { return addr },
	}
	i := 0
	for name, value := range cases {
		addr := fmt.Sprintf("forged%d@example.com", i)
		i++
		codeSignIn(t, newClient(t, srv.Handler()), sender, addr, nil)
		at = at.Add(time.Minute)
		c := newClient(t, srv.Handler())
		c.cookies[srv.seenBrowserName()] = &http.Cookie{Name: srv.seenBrowserName(), Value: value(addr)}
		codeSignIn(t, c, sender, addr, nil)
		if n := newBrowserNotices(t, srv, sender, addr); len(n) != 1 {
			t.Errorf("%s: %d notices, want 1", name, len(n))
		}
	}
}

// The cookie keeps the newest 20 addresses, the address signing in first.
func TestSeenBrowserKeepsTheNewest(t *testing.T) {
	srv, _ := testServer(t)
	c := newClient(t, srv.Handler())
	for i := 0; i < 25; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, ck := range c.cookies {
			req.AddCookie(ck)
		}
		srv.rememberSeenBrowser(rec, req, fmt.Sprintf("p%d@example.com", i))
		for _, ck := range rec.Result().Cookies() {
			c.cookies[ck.Name] = ck
			if ck.MaxAge != 400*24*60*60 || !ck.HttpOnly {
				t.Fatalf("cookie = %+v", ck)
			}
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(c.cookies[srv.seenBrowserName()])
	if got := len(srv.seenBrowserEntries(req)); got != 20 {
		t.Fatalf("entries = %d, want 20", got)
	}
	for i := 0; i < 25; i++ {
		if want := i >= 5; srv.seenBrowser(req, fmt.Sprintf("p%d@example.com", i)) != want {
			t.Errorf("p%d: seen = %v, want %v", i, !want, want)
		}
	}
}

// A sign out on every device makes every browser new again for the address:
// a browser that signed in before it, an intruder's included, causes a
// notice at its next sign-in. An ordinary sign-out does not.
func TestNewBrowserNoticeAfterSignOutEverywhere(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, srv.loc)
	onClock(srv, &at)
	const addr = "user@example.com"
	mine := newClient(t, srv.Handler())
	codeSignIn(t, mine, sender, addr, nil)
	at = at.Add(time.Minute)
	other := newClient(t, srv.Handler())
	codeSignIn(t, other, sender, addr, phone)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 1 {
		t.Fatalf("the second browser: %d notices, want 1", len(n))
	}

	// An ordinary sign-out on the other browser keeps it known.
	at = at.Add(time.Minute)
	other.postForm("/logout", nil)
	codeSignIn(t, other, sender, addr, phone)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 1 {
		t.Fatalf("after an ordinary sign-out: %d notices, want still 1", len(n))
	}

	// A sign out on every device, from this browser while its session is
	// live, makes the other new; the next day's sign-in on it is notified.
	at = at.Add(time.Minute)
	if rec := mine.postForm("/logout", url.Values{"everywhere": {"1"}}); rec.Code != http.StatusFound || srv.seenBrowserCutoff(addr) == 0 {
		t.Fatalf("sign out everywhere = %d, cutoff %d", rec.Code, srv.seenBrowserCutoff(addr))
	}
	at = at.Add(24 * time.Hour)
	codeSignIn(t, other, sender, addr, phone)
	if n := newBrowserNotices(t, srv, sender, addr); len(n) != 2 {
		t.Fatalf("a browser that signed in before the sign out everywhere: %d notices, want 2", len(n))
	}
}

// The entry is keyed under its own label, so it equals no MAC of the bare
// address made with the same secret.
func TestSeenBrowserEntryHasItsOwnLabel(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	got := seenBrowserMAC(secret, "user@example.com", 0)
	for _, input := range []string{"user@example.com", "user@example.com\x000", "seen-browser\x00user@example.com"} {
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(input))
		if base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:seenBrowserMACLen]) == got {
			t.Errorf("the entry equals the MAC of %q", input)
		}
	}
	if seenBrowserMAC(secret, "user@example.com", 1) == got {
		t.Error("the entry does not change with the cutoff")
	}
}
