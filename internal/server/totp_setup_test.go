package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/ratelimit"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/totp"
)

// firstCodeForTest is a TOTP_SETUP_CODE of the accepted shape.
const firstCodeForTest = "3f9a1c07be52d84e6a0b9c13f7e2d5a8"

// setupServer is a server with TOTP on and two administrators: admin, who
// has an authenticator and has passed the admin step in the returned client,
// and boss, who has none.
func setupServer(t *testing.T, adjust func(*config.Config)) (*Server, *captureSender, *client) {
	t.Helper()
	awayFromPeriodEnd(t)
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.TOTPEnabled = true
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
		if adjust != nil {
			adjust(c)
		}
	})
	secret := provisionTOTP(t, srv, "admin@example.com")
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	// A period early, so that a test can use the current period's code and
	// the next one after it: the gateway refuses a code of a step at or
	// below the last one it accepted.
	if rec := stepUp(t, admin, totpNow(t, secret, time.Now().Add(-30*time.Second)), ""); rec.Code != http.StatusFound {
		t.Fatalf("admin step = %d", rec.Code)
	}
	return srv, sender, admin
}

var (
	reSetupCodeShown = regexp.MustCompile(`<p class="totp-code">([0-9A-Z-]+)</p>`)
	reSetupKey       = regexp.MustCompile(`<p class="(?:setup|totp)-key">([A-Z2-7 ]+)</p>`)
)

// createSetupCode has admin create a setup code for target and returns it as
// shown.
func createSetupCode(t *testing.T, admin *client, target string) string {
	t.Helper()
	rec := admin.postForm("/admin/totp/code", url.Values{"csrf": {adminCSRF(t, admin, "/admin/totp")}, "email": {target}})
	m := reSetupCodeShown.FindStringSubmatch(rec.Body.String())
	if rec.Code != http.StatusOK || m == nil {
		t.Fatalf("create setup code for %s = %d:\n%s", target, rec.Code, rec.Body.String())
	}
	return m[1]
}

// enterSetupCode enters a code at the admin door.
func enterSetupCode(t *testing.T, c *client, code string) *httptest.ResponseRecorder {
	t.Helper()
	page := c.get("/totp", nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/totp/setup"`) {
		t.Fatalf("door before the setup code = %d:\n%s", page.Code, page.Body.String())
	}
	return c.postForm("/totp/setup", url.Values{"code": {code}, "csrf": {extractCSRF(t, page.Body.String())}})
}

// pendingKey reads the new secret's key from a page.
func pendingKey(t *testing.T, body string) string {
	t.Helper()
	m := reSetupKey.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no setup key on the page:\n%s", body)
	}
	return strings.ReplaceAll(m[1], " ", "")
}

// confirmAtDoor enters the first code from the new authenticator.
func confirmAtDoor(t *testing.T, c *client, code string) *httptest.ResponseRecorder {
	t.Helper()
	page := c.get("/totp", nil)
	return c.postForm("/totp/setup/confirm", url.Values{"code": {code}, "csrf": {extractCSRF(t, page.Body.String())}})
}

func storedSecret(t *testing.T, srv *Server, addr string) (string, bool) {
	t.Helper()
	s, ok, err := srv.getTOTPSecret(context.Background(), addr)
	if err != nil {
		t.Fatal(err)
	}
	return s, ok
}

// setupNotices returns the notices sent to addr, waiting briefly for them.
func setupNotices(sender *captureSender, addr, subject string) []email.Message {
	deadline := time.Now().Add(2 * time.Second)
	for {
		var out []email.Message
		sender.mu.Lock()
		for _, m := range sender.notices {
			if m.To == addr && strings.Contains(m.Subject, subject) {
				out = append(out, m)
			}
		}
		sender.mu.Unlock()
		if len(out) > 0 || time.Now().After(deadline) {
			return out
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func auditActions(t *testing.T, srv *Server) []store.AdminEvent {
	t.Helper()
	es, err := srv.store.ListAdminEvents(context.Background(), 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func findAudit(es []store.AdminEvent, action string) *store.AdminEvent {
	for i := range es {
		if es[i].Action == action {
			return &es[i]
		}
	}
	return nil
}

// The whole setup-code enrolment: another administrator creates a code,
// sees it once and never the secret; the address signs in by email, enters
// the code at the door, sees its own QR code and key, and holds no admin tier
// until a right code from the new authenticator is entered, after a wrong
// one. Saving it spends the code, records the audit and sends the emails.
func TestSetupCodeEnrolment(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	logged := proclogtest.Capture(t)
	srv, sender, admin := setupServer(t, nil)
	ctx := context.Background()
	code := createSetupCode(t, admin, "boss@example.com")
	if !strings.Contains(admin.get("/admin/totp", nil).Body.String(), "Waiting until") {
		t.Error("the Admin 2FA page does not show the waiting code")
	}
	row, ok, _ := srv.store.GetTOTPSetupCode(ctx, "boss@example.com")
	if !ok || row.CodeHash == code || row.CodeHash != otp.Hash(strings.ReplaceAll(code, "-", "")) || row.CreatedBy != "admin@example.com" {
		t.Fatalf("stored code row = %+v; want only the hash of the code", row)
	}
	if strings.Contains(admin.get("/admin/totp", nil).Body.String(), code) {
		t.Error("the code is shown again after the page is reloaded")
	}

	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	if rec := boss.get("/admin/", nil); !strings.Contains(rec.Header().Get("Location"), "/totp?rd=") {
		t.Fatalf("admin pages = %d %q, want the door", rec.Code, rec.Header().Get("Location"))
	}
	rec := enterSetupCode(t, boss, strings.ToLower(code))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "https://auth.example.com/totp?rd=") {
		t.Fatalf("setup code = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	page := boss.get("/totp", nil).Body.String()
	if !strings.Contains(page, "<svg") || !strings.Contains(page, msgSetupAddTitle) {
		t.Fatalf("the door after the code shows no QR code:\n%s", page)
	}
	key := pendingKey(t, page)
	if strings.Contains(page, "otpauth") {
		t.Error("the otpauth URL is on the page as text")
	}

	// The pending state holds no admin tier.
	if _, ok := storedSecret(t, srv, "boss@example.com"); ok {
		t.Fatal("the secret was saved before it was confirmed")
	}
	if rec := boss.get("/admin/break", nil); rec.Code == http.StatusOK {
		t.Fatal("the admin pages opened before the secret was confirmed")
	}
	if g := groupsAfter(t, srv, boss, anyGuard(t, srv)); strings.Contains(g, "admin") {
		t.Fatalf("pending session groups = %q", g)
	}

	// A wrong code saves nothing; the right one saves and is the step.
	if rec := confirmAtDoor(t, boss, "000000"); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "has not been saved") {
		t.Fatalf("wrong first code = %d", rec.Code)
	}
	if _, ok := storedSecret(t, srv, "boss@example.com"); ok {
		t.Fatal("a wrong first code saved the secret")
	}
	first := totpNow(t, key, time.Now())
	rec = confirmAtDoor(t, boss, first)
	if rec.Code != http.StatusFound && rec.Code != http.StatusOK {
		t.Fatalf("right first code = %d", rec.Code)
	}
	if got, ok := storedSecret(t, srv, "boss@example.com"); !ok || got != key {
		t.Fatal("the confirmed secret is not the one shown")
	}
	if rec := boss.get("/admin/break", nil); rec.Code != http.StatusOK {
		t.Fatalf("admin pages after the first code = %d", rec.Code)
	}
	if _, ok, _ := srv.store.GetTOTPSetupCode(ctx, "boss@example.com"); ok {
		t.Error("the setup code survived its use")
	}
	// The first code is spent: it cannot pass the door again.
	other := newClient(t, srv.Handler())
	loginAs(t, other, sender, "boss@example.com", nil)
	if rec := stepUp(t, other, first, ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("the first code replayed at the door = %d, want 401", rec.Code)
	}

	es := auditActions(t, srv)
	if e := findAudit(es, store.AdminActionTOTPSetupCode); e == nil || e.Actor != "admin@example.com" || e.Target != "boss@example.com" || strings.Contains(e.Detail, code) {
		t.Errorf("code audit = %+v", e)
	}
	if e := findAudit(es, store.AdminActionTOTPEnrol); e == nil || e.Actor != "boss@example.com" || e.Detail != "setup code from admin@example.com" {
		t.Errorf("enrolment audit = %+v", e)
	}
	if len(setupNotices(sender, "boss@example.com", "A setup code has been created")) == 0 {
		t.Error("no email to the other administrators about the code")
	}
	if len(setupNotices(sender, "admin@example.com", "An authenticator has been set up for boss@example.com")) == 0 {
		t.Error("no email to the other administrators about the enrolment")
	}
	mine := setupNotices(sender, "boss@example.com", msgTOTPMailSubject)
	if len(mine) == 0 || !strings.Contains(mine[0].Text, msgTOTPMailNotYou) {
		t.Errorf("the enrolled administrator's email = %+v", mine)
	}
	for _, m := range sender.notices {
		if strings.Contains(m.Text, code) || strings.Contains(m.Text, key) {
			t.Errorf("an email to %s carries the code or the secret", m.To)
		}
	}
	for _, secret := range []string{code, strings.ReplaceAll(code, "-", ""), key} {
		if strings.Contains(logged.String(), secret) {
			t.Errorf("the log carries %q", secret)
		}
	}
}

// A setup code lasts 24 hours.
func TestSetupCodeExpires(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, nil)
	code := createSetupCode(t, admin, "boss@example.com")
	srv.now = func() time.Time { return time.Now().Add(totpSetupCodeTTL + time.Minute) }
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	if rec := enterSetupCode(t, boss, code); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), msgSetupWrong) {
		t.Fatalf("expired code = %d", rec.Code)
	}
}

// A setup code is shown as 26 Crockford characters (130 bits, ASVS
// V11.5.1) in groups of four, and a 16-character code made before the
// length rose, still pending in the database, works until it expires.
func TestSetupCodeLengthAndOlderCodes(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, nil)
	shown := createSetupCode(t, admin, "boss@example.com")
	if raw := strings.ReplaceAll(shown, "-", ""); len(raw) != totp.SetupCodeLength || totp.SetupCodeLength < 26 {
		t.Fatalf("setup code %q has %d characters, want at least 26", shown, len(raw))
	}
	if !regexp.MustCompile(`^([0-9A-Z]{4}-){6}[0-9A-Z]{2}$`).MatchString(shown) {
		t.Fatalf("setup code shown as %q, want groups of four", shown)
	}

	older := "ABCD-EFGH-JKMN-PQRS"
	now := time.Now()
	if err := srv.store.SaveTOTPSetupCode(context.Background(), store.TOTPSetupCode{
		Email: "boss@example.com", CodeHash: otp.Hash(totp.NormalizeSetupCode(older)),
		CreatedBy: "admin@example.com", CreatedAt: now, ExpiresAt: now.Add(totpSetupCodeTTL),
	}); err != nil {
		t.Fatal(err)
	}
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	if rec := enterSetupCode(t, boss, strings.ToLower(older)); rec.Code != http.StatusSeeOther {
		t.Fatalf("a pending 16-character code = %d:\n%s", rec.Code, rec.Body.String())
	}
}

// A new code for the same address replaces the last: the old code is
// refused, and a secret it started cannot be saved.
func TestSetupCodeReplaced(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, nil)
	old := createSetupCode(t, admin, "boss@example.com")
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	if rec := enterSetupCode(t, boss, old); rec.Code != http.StatusSeeOther {
		t.Fatalf("old code = %d", rec.Code)
	}
	key := pendingKey(t, boss.get("/totp", nil).Body.String())
	fresh := createSetupCode(t, admin, "boss@example.com")
	rec := confirmAtDoor(t, boss, totpNow(t, key, time.Now()))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "has been used or replaced") {
		t.Fatalf("confirm after the code was replaced = %d:\n%s", rec.Code, rec.Body.String())
	}
	if _, ok := storedSecret(t, srv, "boss@example.com"); ok {
		t.Fatal("a replaced code saved a secret")
	}
	if rec := enterSetupCode(t, boss, old); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old code after replacement = %d", rec.Code)
	}
	if rec := enterSetupCode(t, boss, fresh); rec.Code != http.StatusSeeOther {
		t.Fatalf("new code = %d", rec.Code)
	}
}

// A setup code is used once: a second session given the same code, with a
// pending secret of its own, cannot save it once the first has, even if the
// first authenticator is removed in between.
func TestSetupCodeSingleUse(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, nil)
	code := createSetupCode(t, admin, "boss@example.com")
	a, b := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, a, sender, "boss@example.com", nil)
	loginAs(t, b, sender, "boss@example.com", nil)
	enterSetupCode(t, a, code)
	enterSetupCode(t, b, code)
	keyA, keyB := pendingKey(t, a.get("/totp", nil).Body.String()), pendingKey(t, b.get("/totp", nil).Body.String())
	if keyA == keyB {
		t.Fatal("two sessions were shown the same secret")
	}
	if rec := confirmAtDoor(t, a, totpNow(t, keyA, time.Now())); rec.Code >= 400 {
		t.Fatalf("first confirm = %d", rec.Code)
	}
	if err := srv.store.DeleteTOTPSecret(context.Background(), "boss@example.com"); err != nil {
		t.Fatal(err)
	}
	if rec := confirmAtDoor(t, b, totpNow(t, keyB, time.Now())); rec.Code != http.StatusConflict {
		t.Fatalf("second confirm with the spent code = %d", rec.Code)
	}
	if _, ok := storedSecret(t, srv, "boss@example.com"); ok {
		t.Fatal("a spent code saved a second secret")
	}
}

// Setup codes are capped per address, over every network, and per network.
func TestSetupCodeGuessesAreCapped(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	t.Run("per address", func(t *testing.T) {
		srv, sender, admin := setupServer(t, nil)
		code := createSetupCode(t, admin, "boss@example.com")
		boss := newClient(t, srv.Handler())
		loginAs(t, boss, sender, "boss@example.com", nil)
		for i := 0; i < srv.cfg.OTPMaxAttempts; i++ {
			if rec := enterSetupCode(t, boss, "AAAA-AAAA-AAAA-AAAA"); rec.Code != http.StatusUnauthorized {
				t.Fatalf("wrong code %d = %d", i+1, rec.Code)
			}
		}
		rec := enterSetupCode(t, boss, code)
		if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), "Too many setup codes") {
			t.Fatalf("right code after the cap = %d", rec.Code)
		}
		if p, ok, _ := srv.store.GetTOTPPending(context.Background(), sessionOf(t, srv, boss).SID); ok {
			t.Fatalf("a pending secret was made past the cap: %+v", p)
		}
		// The cap does not touch the authenticator-code count of the address.
		// The next authenticator attempt is the first of its window.
		if n, _ := srv.store.ReserveTOTPAttempt(context.Background(), "boss@example.com", totpLockoutWindow, time.Now()); n != 1 {
			t.Errorf("setup guesses counted as authenticator codes: attempt %d", n)
		}
	})
	t.Run("per network", func(t *testing.T) {
		srv, sender, admin := setupServer(t, func(c *config.Config) {
			c.RateLimitWrongCodesPerIP = config.RateLimit{Count: 3, Window: time.Hour}
		})
		code := createSetupCode(t, admin, "boss@example.com")
		boss := newClient(t, srv.Handler())
		loginAs(t, boss, sender, "boss@example.com", nil)
		for i := 0; i < 3; i++ {
			enterSetupCode(t, boss, "AAAA-AAAA-AAAA-AAAA")
		}
		if rec := enterSetupCode(t, boss, code); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("right code past the network cap = %d", rec.Code)
		}
	})
}

// A setup code works only for the address it was created for, only while
// that address is an administrator, and only from a normal sign-in of it.
func TestSetupCodeOnlyForItsAddress(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, func(c *config.Config) {
		c.AdminEmails = append(c.AdminEmails, "carol@example.com")
	})
	srv.policy = authz.NewPolicy(srv.cfg.AdminEmails)
	code := createSetupCode(t, admin, "boss@example.com")
	carol := newClient(t, srv.Handler())
	loginAs(t, carol, sender, "carol@example.com", nil)
	if rec := enterSetupCode(t, carol, code); rec.Code != http.StatusUnauthorized {
		t.Fatalf("another administrator's code = %d", rec.Code)
	}
	if _, ok := storedSecret(t, srv, "carol@example.com"); ok {
		t.Fatal("the wrong address set up an authenticator")
	}
	// Removed from ADMIN_EMAILS, boss cannot use the code.
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	csrf := extractCSRF(t, boss.get("/totp", nil).Body.String())
	srv.policy = authz.NewPolicy([]string{"admin@example.com", "carol@example.com"})
	rec := boss.postForm("/totp/setup", url.Values{"code": {code}, "csrf": {csrf}})
	if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login") {
		t.Fatalf("former administrator = %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if _, ok, _ := srv.store.GetTOTPPending(context.Background(), sessionOf(t, srv, boss).SID); ok {
		t.Fatal("a former administrator was given a pending secret")
	}
}

// Neither a break-glass session nor a guest's reaches setup, even with a
// code for the address.
func TestSetupRefusesBreakGlassAndGuests(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := guestServerWith(t, func(c *config.Config) { c.TOTPEnabled = true })
	ctx := context.Background()
	code := "ABCDEFGHJKMNPQRS"
	for _, addr := range []string{"admin@example.com", strangerAddr} {
		if err := srv.store.SaveTOTPSetupCode(ctx, store.TOTPSetupCode{Email: addr, CodeHash: otp.Hash(code), CreatedBy: "x@example.com", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	card := newClient(t, srv.Handler())
	if rec := card.scan(mintCode(t, srv, "Lab 1", "reports")); rec.Code >= 400 {
		t.Fatalf("scan = %d", rec.Code)
	}
	guest := newClient(t, srv.Handler())
	loginGuest(t, guest, sender, strangerAddr)
	srv.policy = authz.NewPolicy([]string{"admin@example.com", strangerAddr})
	for name, c := range map[string]*client{"break-glass": card, "guest": guest} {
		rec := c.postWith("/totp/setup", url.Values{"code": {code}, "csrf": {"x"}}, nil)
		if rec.Code != http.StatusFound {
			t.Errorf("%s at setup = %d, want a redirect away", name, rec.Code)
		}
		id := sessionOf(t, srv, c)
		if id.Kind == "" {
			t.Fatalf("%s session has the normal kind", name)
		}
		if _, ok, _ := srv.store.GetTOTPPending(ctx, id.SID); ok {
			t.Errorf("%s was given a pending secret", name)
		}
	}
	if ok, _ := srv.store.AnyTOTPSecret(ctx, []string{"admin@example.com", strangerAddr}); ok {
		t.Fatal("a secret was set up")
	}
}

// Every setup post needs its form token, and the same origin.
func TestSetupNeedsTokenAndOrigin(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, nil)
	code := createSetupCode(t, admin, "boss@example.com")
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	boss.get("/totp", nil)
	for _, path := range []string{"/totp/setup", "/totp/setup/confirm"} {
		if rec := boss.postForm(path, url.Values{"code": {code}, "csrf": {"forged"}}); rec.Code != http.StatusForbidden {
			t.Errorf("%s with a forged token = %d", path, rec.Code)
		}
		if rec := boss.postWith(path, url.Values{"code": {code}}, map[string]string{"Origin": "https://evil.example.org"}); rec.Code != http.StatusForbidden {
			t.Errorf("%s cross-origin = %d", path, rec.Code)
		}
	}
	if _, ok, _ := srv.store.GetTOTPPending(context.Background(), sessionOf(t, srv, boss).SID); ok {
		t.Fatal("a refused post made a pending secret")
	}
}

// A new setup key expires after totpPendingTTL; the setup code still works
// within its day, so the person can start again.
func TestPendingSecretExpires(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, nil)
	code := createSetupCode(t, admin, "boss@example.com")
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	enterSetupCode(t, boss, code)
	key := pendingKey(t, boss.get("/totp", nil).Body.String())
	later := time.Now().Add(totpPendingTTL + time.Minute)
	srv.now = func() time.Time { return later }
	page := boss.get("/totp", nil).Body.String()
	if !strings.Contains(page, msgSetupKeyExpired) || strings.Contains(page, "<svg") {
		t.Fatalf("door after the key expired:\n%s", page)
	}
	if rec := boss.postForm("/totp/setup/confirm", url.Values{"code": {totpNow(t, key, later)}, "csrf": {extractCSRF(t, page)}}); rec.Code != http.StatusConflict {
		t.Fatalf("confirm after expiry = %d", rec.Code)
	}
	if rec := enterSetupCode(t, boss, code); rec.Code != http.StatusSeeOther {
		t.Fatalf("the code again within its day = %d", rec.Code)
	}
}

// An administrator holding the admin tier replaces their own authenticator:
// the new secret is saved only after a right code from it; their other
// sessions that passed the admin step end, a session that never passed it
// carries on, and this session keeps the tier under a new token.
func TestReplaceOwnAuthenticator(t *testing.T) {
	awayFromPeriodEnd(t)
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, nil)
	old, _ := storedSecret(t, srv, "admin@example.com")
	stepped, plain := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, stepped, sender, "admin@example.com", nil)
	if rec := stepUp(t, stepped, totpNow(t, old, time.Now()), ""); rec.Code != http.StatusFound {
		t.Fatalf("second session's step = %d", rec.Code)
	}
	loginAs(t, plain, sender, "admin@example.com", nil)
	before := admin.cookies[session.SessionCookie].Value

	if rec := startOwn(t, admin, totpNow(t, old, time.Now().Add(30*time.Second))); rec.Code != http.StatusSeeOther {
		t.Fatalf("start = %d", rec.Code)
	}
	page := admin.get("/admin/totp", nil).Body.String()
	key := pendingKey(t, page)
	if rec := admin.postForm("/admin/totp/own/confirm", url.Values{"csrf": {extractCSRF(t, page)}, "code": {"000000"}}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong code = %d", rec.Code)
	}
	if got, _ := storedSecret(t, srv, "admin@example.com"); got != old {
		t.Fatal("a wrong code replaced the secret")
	}
	if rec := verifyAny(t, srv, stepped); rec.Code != http.StatusOK {
		t.Fatal("a wrong code ended a session")
	}
	rec := admin.postForm("/admin/totp/own/confirm", url.Values{"csrf": {adminCSRF(t, admin, "/admin/totp")}, "code": {totpNow(t, key, time.Now())}})
	if rec.Code != http.StatusFound {
		t.Fatalf("right code = %d", rec.Code)
	}
	if got, _ := storedSecret(t, srv, "admin@example.com"); got != key {
		t.Fatal("the new secret was not saved")
	}
	if !strings.Contains(admin.get("/admin/totp", nil).Body.String(), msgTOTPNoticeReplaced) {
		t.Error("no notice of the replacement")
	}
	if admin.cookies[session.SessionCookie].Value == before {
		t.Error("this session kept its token")
	}
	if rec := admin.get("/admin/break", nil); rec.Code != http.StatusOK {
		t.Fatalf("this session after the replacement = %d", rec.Code)
	}
	if rec := verifyAny(t, srv, stepped); rec.Code != http.StatusFound {
		t.Fatalf("a session that passed with the old authenticator survived: %d", rec.Code)
	}
	if rec := verifyAny(t, srv, plain); rec.Code != http.StatusOK {
		t.Fatalf("a session that never passed the step ended: %d", rec.Code)
	}
	if e := findAudit(auditActions(t, srv), store.AdminActionTOTPReplace); e == nil || e.Actor != "admin@example.com" || e.Detail != "" {
		t.Errorf("replacement audit = %+v", e)
	}
	if len(setupNotices(sender, "boss@example.com", "An authenticator has been replaced for admin@example.com")) == 0 {
		t.Error("no email to the other administrators")
	}
	if len(setupNotices(sender, "admin@example.com", msgTOTPMailSubject)) == 0 {
		t.Error("no email to the administrator")
	}
	// The old authenticator no longer opens the door.
	again := newClient(t, srv.Handler())
	loginAs(t, again, sender, "admin@example.com", nil)
	if rec := stepUp(t, again, totpNow(t, old, time.Now().Add(30*time.Second)), ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("old authenticator at the door = %d", rec.Code)
	}
}

// Cancelling a new authenticator keeps the current one.
func TestCancelOwnAuthenticator(t *testing.T) {
	awayFromPeriodEnd(t)
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := setupServer(t, nil)
	old, _ := storedSecret(t, srv, "admin@example.com")
	if rec := startOwn(t, admin, totpNow(t, old, time.Now().Add(30*time.Second))); rec.Code != http.StatusSeeOther {
		t.Fatalf("start = %d", rec.Code)
	}
	if !strings.Contains(admin.get("/admin/totp", nil).Body.String(), msgTOTPOwnKeep) {
		t.Fatal("no way to keep the current authenticator")
	}
	if rec := admin.postForm("/admin/totp/own/cancel", url.Values{"csrf": {adminCSRF(t, admin, "/admin/totp")}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("cancel = %d", rec.Code)
	}
	if strings.Contains(admin.get("/admin/totp", nil).Body.String(), `class="totp-qr"`) {
		t.Error("the new authenticator is still shown")
	}
	if got, _ := storedSecret(t, srv, "admin@example.com"); got != old {
		t.Error("cancelling changed the secret")
	}
}

// The first-administrator code: accepted while no administrator has an
// authenticator, saved only after a right first code, then spent for good,
// even if every authenticator is later removed; refused while any
// administrator has one.
func TestFirstAdministratorCode(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.TOTPEnabled = true
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
		c.TOTPSetupCode = firstCodeForTest
	})
	srv.policy = authz.NewPolicy(srv.cfg.AdminEmails)
	ctx := context.Background()
	admin := newClient(t, srv.Handler())
	loginAs(t, admin, sender, "admin@example.com", nil)
	if rec := enterSetupCode(t, admin, firstCodeForTest); rec.Code != http.StatusSeeOther {
		t.Fatalf("first-administrator code = %d", rec.Code)
	}
	key := pendingKey(t, admin.get("/totp", nil).Body.String())
	if spent, _ := srv.store.TOTPSetupSpent(ctx, otp.Hash(firstCodeForTest)); spent {
		t.Fatal("the code was spent before the secret was confirmed")
	}
	if rec := confirmAtDoor(t, admin, totpNow(t, key, time.Now())); rec.Code >= 400 {
		t.Fatalf("confirm = %d", rec.Code)
	}
	if _, ok := storedSecret(t, srv, "admin@example.com"); !ok {
		t.Fatal("no secret saved")
	}
	if spent, _ := srv.store.TOTPSetupSpent(ctx, otp.Hash(firstCodeForTest)); !spent {
		t.Fatal("the code was not recorded as spent")
	}
	if e := findAudit(auditActions(t, srv), store.AdminActionTOTPEnrol); e == nil || e.Detail != msgTOTPAuditFromFirst {
		t.Errorf("audit = %+v", e)
	}
	if len(setupNotices(sender, "boss@example.com", "An authenticator has been set up for admin@example.com")) == 0 {
		t.Error("no email to the other administrators")
	}

	// Refused while an administrator has an authenticator.
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	if rec := enterSetupCode(t, boss, firstCodeForTest); rec.Code != http.StatusUnauthorized {
		t.Fatalf("code with an authenticator set up = %d", rec.Code)
	}
	// Spent for good: refused even once no one has an authenticator.
	if err := srv.store.DeleteTOTPSecret(ctx, "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	if rec := enterSetupCode(t, boss, firstCodeForTest); rec.Code != http.StatusUnauthorized {
		t.Fatalf("spent code = %d", rec.Code)
	}
}

// Two administrators racing with the first-administrator code: one saves.
func TestFirstAdministratorCodeRace(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServerWith(t, func(c *config.Config) {
		c.TOTPEnabled = true
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
		c.TOTPSetupCode = firstCodeForTest
	})
	srv.policy = authz.NewPolicy(srv.cfg.AdminEmails)
	a, b := newClient(t, srv.Handler()), newClient(t, srv.Handler())
	loginAs(t, a, sender, "admin@example.com", nil)
	loginAs(t, b, sender, "boss@example.com", nil)
	enterSetupCode(t, a, firstCodeForTest)
	enterSetupCode(t, b, firstCodeForTest)
	ka, kb := pendingKey(t, a.get("/totp", nil).Body.String()), pendingKey(t, b.get("/totp", nil).Body.String())
	if rec := confirmAtDoor(t, a, totpNow(t, ka, time.Now())); rec.Code >= 400 {
		t.Fatalf("first = %d", rec.Code)
	}
	if rec := confirmAtDoor(t, b, totpNow(t, kb, time.Now())); rec.Code != http.StatusConflict {
		t.Fatalf("second = %d", rec.Code)
	}
	if _, ok := storedSecret(t, srv, "boss@example.com"); ok {
		t.Fatal("the first-administrator code set up two authenticators")
	}
}

// The start-up log says whether TOTP_SETUP_CODE will be accepted, warns the
// owner to remove it once it will not, and never prints it.
func TestFirstAdministratorCodeStartUpLog(t *testing.T) {
	buf := proclogtest.Capture(t)
	srv, _ := testServerWith(t, func(c *config.Config) { c.TOTPSetupCode = firstCodeForTest })
	restart := func() string {
		buf.Reset()
		if _, err := New(srv.cfg, srv.store, srv.sender); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	if out := restart(); !strings.Contains(out, msgFirstCodeHonoured) {
		t.Errorf("no secrets: log = %s", out)
	}
	provisionTOTP(t, srv, "admin@example.com")
	if out := restart(); !strings.Contains(out, msgFirstCodeHasOne) {
		t.Errorf("a secret: log = %s", out)
	}
	// Starting with an administrator's authenticator spent the code, so it
	// is refused even once every authenticator is removed.
	ctx := context.Background()
	if spent, _ := srv.store.TOTPSetupSpent(ctx, otp.Hash(firstCodeForTest)); !spent {
		t.Fatal("start-up with an authenticator set up did not spend the code")
	}
	if err := srv.store.DeleteTOTPSecret(ctx, "admin@example.com"); err != nil {
		t.Fatal(err)
	}
	if out := restart(); !strings.Contains(out, msgFirstCodeSpent) {
		t.Errorf("spent: log = %s", out)
	}
	if strings.Contains(buf.String(), firstCodeForTest) {
		t.Error("the code reached the log")
	}
}

// The Admin 2FA page refuses a code for an unknown address, for oneself, for
// an administrator who has an authenticator, and without the form token.
func TestSetupCodeCreationGuards(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := setupServer(t, nil)
	post := func(target string, withToken bool) *httptest.ResponseRecorder {
		form := url.Values{"email": {target}}
		if withToken {
			form.Set("csrf", adminCSRF(t, admin, "/admin/totp"))
		}
		return admin.postForm("/admin/totp/code", form)
	}
	if rec := post("stranger@evil.com", true); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "is not one of the administrators") {
		t.Errorf("unknown address = %d", rec.Code)
	}
	if rec := post("admin@example.com", true); rec.Code != http.StatusBadRequest {
		t.Errorf("oneself = %d", rec.Code)
	}
	provisionTOTP(t, srv, "boss@example.com")
	if rec := post("boss@example.com", true); rec.Code != http.StatusConflict {
		t.Errorf("an administrator with an authenticator = %d", rec.Code)
	}
	if rec := post("boss@example.com", false); rec.Code != http.StatusForbidden {
		t.Errorf("no form token = %d", rec.Code)
	}
	for _, addr := range []string{"stranger@evil.com", "admin@example.com", "boss@example.com"} {
		if _, ok, _ := srv.store.GetTOTPSetupCode(context.Background(), addr); ok {
			t.Errorf("a refused request stored a code for %s", addr)
		}
	}
}

// Removing an authenticator is audited and emailed to the other
// administrators.
func TestRemovingAnAuthenticatorIsAnnounced(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, nil)
	provisionTOTP(t, srv, "boss@example.com")
	rec := admin.postForm("/admin/totp/remove", url.Values{"csrf": {adminCSRF(t, admin, "/admin/totp")}, "email": {"boss@example.com"}})
	if rec.Code != http.StatusFound {
		t.Fatalf("remove = %d", rec.Code)
	}
	if _, ok := storedSecret(t, srv, "boss@example.com"); ok {
		t.Fatal("the secret survived")
	}
	if e := findAudit(auditActions(t, srv), store.AdminActionTOTPRemove); e == nil || e.Target != "boss@example.com" {
		t.Errorf("audit = %+v", e)
	}
	if len(setupNotices(sender, "boss@example.com", "An authenticator has been removed for boss@example.com")) == 0 {
		t.Error("no email to the other administrators")
	}
}

// The retired flow, in which an administrator was shown another's secret, is
// gone.
func TestIssuerNeverSeesASecret(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := setupServer(t, nil)
	rec := admin.postForm("/admin/totp/generate", url.Values{"csrf": {adminCSRF(t, admin, "/admin/totp")}, "email": {"boss@example.com"}})
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /admin/totp/generate = %d, want gone", rec.Code)
	}
	if _, ok := storedSecret(t, srv, "boss@example.com"); ok {
		t.Fatal("a secret was made")
	}
	if strings.Contains(createSetupCodeBody(t, admin, "boss@example.com"), "otpauth") {
		t.Fatal("creating a setup code shows a secret")
	}
}

func createSetupCodeBody(t *testing.T, admin *client, target string) string {
	t.Helper()
	return admin.postForm("/admin/totp/code", url.Values{"csrf": {adminCSRF(t, admin, "/admin/totp")}, "email": {target}}).Body.String()
}

// startOwn starts a new authenticator of one's own on Admin 2FA, with code
// from the current authenticator ("" for none).
func startOwn(t *testing.T, c *client, code string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"csrf": {adminCSRF(t, c, "/admin/totp")}}
	if code != "" {
		form.Set("code", code)
	}
	return c.postForm("/admin/totp/own", form)
}

// A session holding the admin tier, perhaps stolen, cannot start a new
// authenticator without a right code from the current one: none, a wrong
// one, or one already used is refused, and no pending secret is made.
func TestStolenTierCannotReplaceTheAuthenticator(t *testing.T) {
	awayFromPeriodEnd(t)
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := setupServer(t, nil)
	old, _ := storedSecret(t, srv, "admin@example.com")
	used := totpNow(t, old, time.Now().Add(-30*time.Second)) // the step setupServer took
	for name, code := range map[string]string{"no code": "", "a wrong code": "000000", "a used code": used} {
		rec := startOwn(t, admin, code)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "has not been replaced") {
			t.Errorf("%s = %d", name, rec.Code)
		}
	}
	if _, ok, _ := srv.store.GetTOTPPending(context.Background(), sessionOf(t, srv, admin).SID); ok {
		t.Fatal("a pending secret was made without the current code")
	}
	if strings.Contains(admin.get("/admin/totp", nil).Body.String(), `class="totp-qr"`) {
		t.Fatal("a new secret was shown")
	}
	if got, _ := storedSecret(t, srv, "admin@example.com"); got != old {
		t.Fatal("the secret changed")
	}
}

// Without an authenticator, starting one of your own needs a sign-in by
// emailed code within passkeyFreshness (and, with TOTP on, a current step),
// as adding a passkey does.
func TestOwnSetupWithoutAnAuthenticatorNeedsAFreshSignIn(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender := testServer(t) // TOTP off
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "admin@example.com", nil)
	later := time.Now().Add(passkeyFreshness + time.Minute)
	srv.now = func() time.Time { return later }
	rec := startOwn(t, c, "")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "signed in more than 15 minutes ago") {
		t.Fatalf("stale sign-in = %d", rec.Code)
	}
	if _, ok, _ := srv.store.GetTOTPPending(context.Background(), sessionOf(t, srv, c).SID); ok {
		t.Fatal("a stale sign-in started a new authenticator")
	}
	srv.now = time.Now
	fresh := newClient(t, srv.Handler())
	loginAs(t, fresh, sender, "admin@example.com", nil)
	if rec := startOwn(t, fresh, ""); rec.Code != http.StatusSeeOther {
		t.Fatalf("fresh sign-in = %d", rec.Code)
	}
}

// Once any administrator has an authenticator, saved by any route,
// TOTP_SETUP_CODE is spent for good: refused at the door with no secret
// shown, and still refused after every authenticator is removed.
func TestFirstCodeSpentOnceAnyAuthenticatorIsSaved(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, func(c *config.Config) {
		c.TOTPSetupCode = firstCodeForTest
		c.AdminEmails = append(c.AdminEmails, "carol@example.com")
	})
	ctx := context.Background()
	boss := newClient(t, srv.Handler())
	loginAs(t, boss, sender, "boss@example.com", nil)
	// Door level: admin has an authenticator, so the code is refused.
	if rec := enterSetupCode(t, boss, firstCodeForTest); rec.Code != http.StatusUnauthorized {
		t.Fatalf("first code with an authenticator set up = %d", rec.Code)
	}
	if page := boss.get("/totp", nil).Body.String(); strings.Contains(page, "<svg") || strings.Contains(page, `class="setup-key"`) {
		t.Fatal("the door showed a secret")
	}
	// boss enrols with a setup code; saving it spends the first code.
	code := createSetupCode(t, admin, "boss@example.com")
	enterSetupCode(t, boss, code)
	key := pendingKey(t, boss.get("/totp", nil).Body.String())
	if rec := confirmAtDoor(t, boss, totpNow(t, key, time.Now())); rec.Code >= 400 {
		t.Fatalf("confirm = %d", rec.Code)
	}
	if spent, _ := srv.store.TOTPSetupSpent(ctx, otp.Hash(firstCodeForTest)); !spent {
		t.Fatal("saving an authenticator did not spend TOTP_SETUP_CODE")
	}
	for _, a := range srv.cfg.AdminEmails {
		if err := srv.store.DeleteTOTPSecret(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	carol := newClient(t, srv.Handler())
	loginAs(t, carol, sender, "carol@example.com", nil)
	if rec := enterSetupCode(t, carol, firstCodeForTest); rec.Code != http.StatusUnauthorized {
		t.Fatalf("first code after every authenticator was removed = %d", rec.Code)
	}
}

// The per-address cap on setup codes survives signing in again.
func TestSetupCodeCapSurvivesNewSession(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, _ := setupServer(t, nil)
	srv.wrongCodes = ratelimit.New(10000, time.Minute)
	for i := 0; i <= srv.cfg.OTPMaxAttempts; i++ {
		c := newClient(t, srv.Handler())
		loginAs(t, c, sender, "boss@example.com", nil)
		rec := enterSetupCode(t, c, "AAAA-AAAA-AAAA-AAAA")
		if i < srv.cfg.OTPMaxAttempts && rec.Code != http.StatusUnauthorized {
			t.Fatalf("guess %d = %d", i, rec.Code)
		}
		if i == srv.cfg.OTPMaxAttempts && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("guess past the cap from a new session = %d", rec.Code)
		}
	}
}

// Many sessions of one address, each holding a pending secret from one
// setup code, confirm at once: exactly one secret is saved, the winner's.
func TestConcurrentConfirmsOfOneCodeSaveOne(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	srv, sender, admin := setupServer(t, func(c *config.Config) { c.OTPMaxAttempts = 100 })
	srv.wrongCodes = ratelimit.New(10000, time.Minute)
	code := createSetupCode(t, admin, "boss@example.com")
	const n = 8
	cs, keys, forms := make([]*client, n), make([]string, n), make([]url.Values, n)
	for i := range cs {
		cs[i] = newClient(t, srv.Handler())
		loginAs(t, cs[i], sender, "boss@example.com", nil)
		if rec := enterSetupCode(t, cs[i], code); rec.Code != http.StatusSeeOther {
			t.Fatalf("enter %d = %d", i, rec.Code)
		}
		page := cs[i].get("/totp", nil).Body.String()
		keys[i] = pendingKey(t, page)
		forms[i] = url.Values{"code": {totpNow(t, keys[i], time.Now())}, "csrf": {extractCSRF(t, page)}}
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	codes, locs := make([]int, n), make([]string, n)
	for i := range cs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			rec := cs[i].postForm("/totp/setup/confirm", forms[i])
			codes[i], locs[i] = rec.Code, rec.Header().Get("Location")
		}(i)
	}
	close(start)
	wg.Wait()
	ok, winner := 0, -1
	for i, c := range codes {
		if (c == http.StatusFound && !strings.Contains(locs[i], "/totp")) || c == http.StatusOK {
			ok, winner = ok+1, i
		}
	}
	stored, has := storedSecret(t, srv, "boss@example.com")
	if ok != 1 || !has || stored != keys[winner] {
		t.Fatalf("%d saved, has=%v, codes=%v", ok, has, codes)
	}
}
