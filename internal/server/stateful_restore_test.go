package server

import (
	"context"
	"math/rand"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/totp"
)

// Finding G84, fixed by G87: restoring a backup of the database brought back
// what was revoked after the backup was taken, since every revocation is a
// change to the database. The restore guard now finds the restore at the
// next start, signs everyone out, makes every code, passkey challenge and
// open invitation from before unusable, and makes again every removal it
// recorded since the backup outside the backups. This test takes the backup,
// revokes each thing through the paths an administrator or a person uses,
// restores, and checks that nothing comes back: a copied session cookie, a
// removed passkey, a withdrawn or replaced card's old token, a removed
// authenticator, a removed role or list membership, an emailed code already
// used, a passkey sign-in already used, and an accepted invitation.
//
// What is lost with the backup stays lost: a session made after it, and a
// replaced card's new token (the card is withdrawn, since its new code is
// gone). The authenticator replay guard and the rate limits are held in
// memory and are emptied by any restart, restore or not (G85).
func TestRestoringABackupRevivesNothing(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	w := newWorld(t, sfRand{rand.New(rand.NewSource(1))}, "restore")
	by := func(name string) *sfBrowser {
		for _, b := range append(w.browsers, w.kiosks...) {
			if b.name == name {
				return b
			}
		}
		t.Fatalf("no browser %s", name)
		return nil
	}
	signIn := func(b *sfBrowser) string {
		t.Helper()
		w.requestCode(b)
		cur := w.m.codes[b.who.email]
		if cur == nil || cur.plain == "" {
			t.Fatalf("%s: no code", b.name)
		}
		w.enterCode(b, b.who.email, cur.plain, cur)
		if b.token() == "" {
			t.Fatalf("%s did not sign in: %s", b.name, w.broken)
		}
		return b.token()
	}
	// verifyWith answers /verify for app with only tok as the cookie.
	verifyWith := func(tok, app string) int {
		c := newClient(t, w.handler)
		c.cookies[session.SessionCookie] = &http.Cookie{Name: session.SessionCookie, Value: tok}
		return c.get("/verify", guardHeaders(app)).Code
	}
	scan := func(token string) bool {
		c := newClient(t, w.handler)
		c.scan(token)
		return c.cookies[session.SessionCookie] != nil
	}
	admin := by("admin-laptop")
	adminPost := func(page, path string, form url.Values) {
		t.Helper()
		if ok, _, _ := w.adminPost(admin, page, path, form, false); !ok {
			t.Fatalf("%s was refused: %s", path, w.broken)
		}
	}
	stepUp := func(b *sfBrowser, secret string) bool {
		page := b.c.get("/totp", b.hdr(nil)).Body.String()
		code, err := totp.GenerateCode(secret, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		before := b.token()
		b.c.postWith("/totp", url.Values{"code": {code}, "csrf": {csrfIn(page)}}, b.hdr(nil))
		return b.token() != before && b.token() != ""
	}

	// Before the backup: amy is signed in on her laptop, and her phone has a
	// passkey; the card is in use; the administrator holds the tier; mo has
	// been sent a code; ivy's invitation is open.
	stolen := signIn(by("amy-laptop"))
	phone := by("amy-phone")
	signIn(phone)
	w.registerOn(phone)
	var pk *sfPasskey
	for _, p := range w.m.passkeys {
		pk = p
	}
	if pk == nil {
		t.Fatalf("no passkey was registered: %s", w.broken)
	}
	card := w.theCard()
	oldCard := card.token
	if !scan(oldCard) {
		t.Fatal("the card did not grant")
	}
	signIn(admin)
	w.stepUp(admin)
	if s := w.m.sessions[admin.token()]; s == nil || !w.adminTier(s) {
		t.Fatalf("the administrator did not pass the step: %s", w.broken)
	}
	adaSecret := w.m.totp["ada@example.com"]
	mo, laptop := by("mo-phone"), by("mo-laptop")
	w.requestCode(mo)
	moCode := w.m.codes["mo@partner.org"].plain
	// mo's laptop holds the same code step, as a second tab would.
	for k, v := range mo.c.cookies {
		cp := *v
		laptop.c.cookies[k] = &cp
	}
	w.actSnapshot()

	// After the backup, everything is revoked, and mo signs in with the code.
	w.advance(time.Minute)
	// amy signs in with her passkey; the sign-in is kept, cookies and all.
	w.passkeySignIn(phone)
	if len(w.assertions) != 1 {
		t.Fatalf("the passkey did not sign in: %s", w.broken)
	}
	used := w.assertions[0]
	w.enterCode(mo, "mo@partner.org", moCode, w.m.codes["mo@partner.org"])
	moAfter := mo.token()
	by("amy-laptop").c.postWith("/logout", url.Values{"everywhere": {"1"}}, nil)
	adminPost("/admin/access?email=amy%40example.com", "/admin/passkeys/remove", url.Values{"email": {"amy@example.com"}})
	adminPost("/admin/break/1", "/admin/break/1/remint", url.Values{})
	adminPost("/admin/totp", "/admin/totp/remove", url.Values{"email": {"ada@example.com"}})
	adminPost("/admin/groups/"+sfList, "/admin/groups/"+sfList+"/members/delete", url.Values{"email": {"mo@partner.org"}})
	if err := removeRoleAssignment(context.Background(), w.srv.store, "clinic", "user", "person", "mo@partner.org"); err != nil {
		t.Fatal(err)
	}
	w.srv.forgetRoles()
	w.actAcceptInvite()
	if !w.m.invites[0].accepted {
		w.syncInvite()
	}
	if moAfter == "" || !w.m.invites[0].accepted {
		t.Fatalf("setting up after the backup failed: mo %q, invitation %v, %s", moAfter, w.m.invites[0].accepted, w.broken)
	}
	row, _, err := w.sql.GetBreakGlassCode(context.Background(), card.id)
	if err != nil {
		t.Fatal(err)
	}
	newCard, err := w.srv.secrets.Open(row.TokenEnc)
	if err != nil || newCard == oldCard {
		t.Fatalf("the card was not replaced: %v", err)
	}
	if !scan(newCard) {
		t.Fatal("the replaced card's new token does not grant")
	}
	if verifyWith(stolen, "rota") == http.StatusOK || scan(oldCard) {
		t.Fatal("before the restore, a revoked session or card still worked")
	}

	w.advance(time.Minute)
	w.actRestore()

	revived := map[string]bool{
		"a copy of a session cookie signed out everywhere": verifyWith(stolen, "rota") == http.StatusOK,
		"a replaced card's old token":                      scan(oldCard),
	}
	// A removed passkey.
	fresh := &sfBrowser{name: "a new phone", who: phone.who, phone: true, c: newClient(t, w.handler)}
	w.passkeySignIn(fresh)
	revived["a removed passkey"] = fresh.token() != ""
	// A passkey sign-in already used, sent again with its cookies.
	again := newClient(t, w.handler)
	for k, v := range used.jar {
		cp := *v
		again.cookies[k] = &cp
	}
	delete(again.cookies, session.SessionCookie)
	again.postWith("/passkey/login", used.form, map[string]string{"User-Agent": iphoneUA})
	revived["a passkey sign-in already used"] = again.cookies[session.SessionCookie] != nil
	// A removed authenticator.
	ada := by("ada-laptop")
	signIn(ada)
	revived["a removed authenticator"] = stepUp(ada, adaSecret)
	// A spent code, on another of mo's browsers, and the role and list
	// membership taken from mo.
	laptop.c.postWith("/verify-code", url.Values{"code": {moCode}, "rd": {laptop.who.rd}}, laptop.hdr(nil))
	moTok := laptop.token()
	revived["an emailed code already used"] = moTok != ""
	revived["a list membership removed"] = moTok != "" && verifyWith(moTok, "ward") == http.StatusOK
	revived["a role removed in the database"] = moTok != "" && verifyWith(moTok, "clinic") == http.StatusOK
	// The invitation.
	inv := w.m.invites[0]
	ivy := &sfBrowser{name: "ivy's laptop", who: w.people[inv.email], c: newClient(t, w.handler)}
	ivy.c.get("/invite/"+inv.token, ivy.hdr(nil))
	ivy.c.postWith("/invite/send", url.Values{"token": {inv.token}}, ivy.hdr(nil))
	w.settle()
	revived["an accepted invitation"] = w.m.codes[inv.email] != nil && w.m.codes[inv.email].plain != ""

	for what, back := range revived {
		if back {
			t.Errorf("restoring the backup revived %s (G84, G87)", what)
		}
	}
	if ev, err := w.sql.ListAdminEvents(context.Background(), 1, 0); err != nil || len(ev) != 1 || ev[0].Actor != restoreguard.ActorRestoreDetected {
		t.Errorf("the restore is not in the admin log: %v %+v", err, ev)
	}
	// Not revived: what was made after the backup.
	if verifyWith(moAfter, "apply") != http.StatusFound {
		t.Error("a session made after the backup survived its restore")
	}
	if scan(newCard) {
		t.Error("a card token made after the backup survived its restore")
	}
}

// G85, fixed: a code used at the admin door is refused on another browser
// of the same administrator after a restart, which empties the memory guard
// (totpReplay), because the last step accepted is kept in the database
// (totp_secrets.last_step, G6).
func TestAuthenticatorCodeRefusedAgainAfterARestart(t *testing.T) {
	// Standard build only: the admin door (/totp), which the demonstration build does not route.
	standardOnly(t)
	w := newWorld(t, sfRand{rand.New(rand.NewSource(1))}, "replay")
	secret := w.m.totp["admin@example.com"]
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	step := func(b *sfBrowser) bool {
		w.requestCode(b)
		cur := w.m.codes[b.who.email]
		w.enterCode(b, b.who.email, cur.plain, cur)
		page := b.c.get("/totp", b.hdr(nil)).Body.String()
		before := b.token()
		b.c.postWith("/totp", url.Values{"code": {code}, "csrf": {csrfIn(page)}}, b.hdr(nil))
		return b.token() != before && b.token() != ""
	}
	laptop, phone := w.browsers[2], w.browsers[3]
	if !step(laptop) {
		t.Fatal("the code did not pass the admin step")
	}
	w.advance(time.Minute)
	other := &sfBrowser{name: "admin-desktop", who: laptop.who, c: newClient(t, w.handler)}
	if step(other) {
		t.Fatal("the code passed the admin step twice without a restart")
	}
	w.advance(time.Second)
	w.actRestart()
	if step(phone) {
		t.Error("after a restart the used code passed the admin step again")
	}
}
