package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// noteKeys are the claim keys of a note, raw, so that a missing key differs
// from an empty one.
func noteKeys(t *testing.T, what, tok string) map[string]json.RawMessage {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("%s: not a compact JWS", what)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// noTeamIn fails when either note of an admitted answer has a team key,
// or the answer sends a Remote-Team header.
func noTeamIn(t *testing.T, what string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d, want 200", what, rec.Code)
	}
	for _, h := range []string{"Remote-Assertion", "Remote-Assertion-ML-DSA-87"} {
		toks := rec.Result().Header.Values(h)
		if len(toks) != 1 || toks[0] == "" {
			t.Fatalf("%s: %d %s headers", what, len(toks), h)
		}
		if v, ok := noteKeys(t, what, toks[0])["team"]; ok {
			t.Errorf("%s: %s carries team %s; the standard build sends none", what, h, v)
		}
	}
	if v := rec.Result().Header.Values("Remote-Team"); len(v) != 0 {
		t.Errorf("%s: the answer sends Remote-Team %q", what, v)
	}
}

// Nothing in a request sets a team: not a header, a query, a cookie, or
// anything a client could send. Every kind of admission's notes have no
// team key in the standard build.
func TestNoRequestSetsATeam(t *testing.T) {
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	withSigner(t, srv)
	withMLDSASigner(t, srv)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	fixedClock(srv)

	anon := newClient(t, srv.Handler())
	noTeamIn(t, "a network reader", anon.get("/verify", roleGuard("nd", "")))

	p := newClient(t, srv.Handler())
	loginAs(t, p, sender, "user@example.com", nil)
	noTeamIn(t, "a person", p.get("/verify", roleGuard("caffeine", "")))

	forged := roleGuard("caffeine", "")
	forged["Remote-Team"] = "wforged"
	forged["X-Remote-Team"] = "wforged"
	forged["Team"] = "wforged"
	forged["X-Forwarded-Uri"] = "/?team=wforged"
	noTeamIn(t, "a person with a forged team header and query", p.get("/verify", forged))
	p.cookies["team"] = &http.Cookie{Name: "team", Value: "wforged"}
	noTeamIn(t, "a person with a team cookie", p.get("/verify?team=wforged", forged))
}

// A session row with a team was written by a demonstration build. The
// standard build refuses it as no session (it is not loaded, so its cookie
// is sent to sign in) and warns once, without the team, that a
// demonstration database has reached it. A row without one is untouched.
func TestStandardBuildRefusesATeamSession(t *testing.T) {
	// Standard build only: the standard build refuses a team session, and the demonstration build keeps it.
	standardOnly(t)
	srv, sender := rolesServer(t, "")
	withSigner(t, srv)
	withMLDSASigner(t, srv)
	mustDomainGroup(t, srv, "staff", "example.com")
	mustAssign(t, srv, store.RoleAssignment{App: "caffeine", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	fixedClock(srv)
	ctx := context.Background()

	demo := newClient(t, srv.Handler())
	loginAs(t, demo, sender, "demo@example.com", nil)
	plain := newClient(t, srv.Handler())
	loginAs(t, plain, sender, "plain@example.com", nil)
	noTeamIn(t, "before", demo.get("/verify", roleGuard("caffeine", "")))

	// Rewrite the first session's row as a demonstration build would have
	// written it: the same token, with a team.
	var row store.Session
	for _, x := range srv.live.byID {
		if x.Email == "demo@example.com" {
			row = *x
		}
	}
	if row.ID == 0 {
		t.Fatal("no session row for the first sign-in")
	}
	if err := srv.store.DeleteSessions(ctx, []int64{row.ID}); err != nil {
		t.Fatal(err)
	}
	row.Team = "wsecretteam"
	if _, err := srv.store.CreateSession(ctx, row); err != nil {
		t.Fatal(err)
	}

	// A restart: the sessions are loaded again from the database.
	live, err := loadSessions(ctx, srv.store, srv.now())
	if err != nil {
		t.Fatal(err)
	}
	srv.live = live
	if live.teamRows != 1 {
		t.Fatalf("%d rows with a team refused, want 1", live.teamRows)
	}
	for _, x := range live.byID {
		if x.Team != "" {
			t.Fatalf("a row with a team was loaded: session %d", x.ID)
		}
	}
	// The row is deleted, not merely left unloaded, so that Sign out
	// everyone and a restore cannot miss it, and a later start (or an
	// earlier release started on this database) finds none.
	rows, err := srv.store.ListSessions(ctx, srv.now())
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range rows {
		if x.Team != "" || x.Email == "demo@example.com" {
			t.Fatalf("the row with a team is still stored: session %d", x.ID)
		}
	}
	if again, err := loadSessions(ctx, srv.store, srv.now()); err != nil || again.teamRows != 0 {
		t.Fatalf("a second start found %d rows with a team (%v), want 0", again.teamRows, err)
	}

	wantLogin(t, "the demonstration session's cookie", demo.get("/verify", roleGuard("caffeine", "")))
	noTeamIn(t, "the session without a team", plain.get("/verify", roleGuard("caffeine", "")))

	var got []string
	logf := func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) }
	srv.warnTeamRows(logf)
	if len(got) != 1 || !strings.HasPrefix(got[0], "WARNING: ") || !strings.Contains(got[0], "demonstration") {
		t.Fatalf("start-up log %q, want one warning about a demonstration database", got)
	}
	if strings.Contains(got[0], "wsecretteam") || strings.Contains(got[0], "demo@example.com") {
		t.Errorf("the warning names the team or the person: %q", got[0])
	}

	// No warning when there is nothing to warn about.
	got = nil
	srv.live.teamRows = 0
	srv.warnTeamRows(logf)
	if len(got) != 0 {
		t.Errorf("a warning with no rows refused: %q", got)
	}
}

// admit signs a session's team into both notes, byte for byte, and
// sends it in no header; a team the notes refuse admits nothing.
func TestAdmitSignsTheSessionTeam(t *testing.T) {
	srv, _ := testServer(t)
	withSigner(t, srv)
	withMLDSASigner(t, srv)
	fixedClock(srv)

	rec := httptest.NewRecorder()
	srv.admit(rec, "caffeine", "alex.morgan.k4q7za@demo.example.invalid", "user", "person", "wk4q7z", srv.now())
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	for _, h := range []string{"Remote-Assertion", "Remote-Assertion-ML-DSA-87"} {
		if got := string(noteKeys(t, h, rec.Result().Header.Get(h))["team"]); got != `"wk4q7z"` {
			t.Errorf("%s team = %s, want \"wk4q7z\"", h, got)
		}
	}
	if v := rec.Result().Header.Values("Remote-Team"); len(v) != 0 {
		t.Errorf("admit sent Remote-Team %q", v)
	}

	for _, bad := range []string{"0100", "W", "a\r\nX-Evil: 1", "{http.reverse_proxy.header.Remote-Team}"} {
		rec := httptest.NewRecorder()
		srv.admit(rec, "caffeine", "amy@example.com", "user", "person", bad, srv.now())
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("team %q: status %d, want 500", bad, rec.Code)
		}
		for _, h := range []string{"Remote-User", "Remote-Email", "Remote-Roles", "Remote-Assertion", "Remote-Assertion-ML-DSA-87"} {
			if v := rec.Result().Header.Values(h); len(v) != 0 {
				t.Errorf("team %q: a refusal sent %s %q", bad, h, v)
			}
		}
	}
}

// A new token for an existing session (Sign out other devices) keeps the
// session's team: newSessionRow carries it from the identity, which
// carries it from the row.
func TestRotationKeepsTheTeam(t *testing.T) {
	srv, sender := testServer(t)
	fixedClock(srv)
	ctx := context.Background()
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	var row *store.Session
	for _, x := range srv.live.byID {
		row = x
	}
	if row == nil {
		t.Fatal("no session")
	}
	row.Team = "wk4q7z" // as a demonstration build's sign-in would have stored it
	id := identityOf(row)
	if id.Team != "wk4q7z" {
		t.Fatalf("identityOf dropped the team: %q", id.Team)
	}
	req := httptest.NewRequest(http.MethodPost, "/sessions/end-others", nil)
	rec := httptest.NewRecorder()
	if _, live, err := srv.endOthersAndRotate(rec, req, id, srv.now(), func(*store.Session) bool { return true }); err != nil || !live {
		t.Fatalf("rotate: live %v, %v", live, err)
	}
	rows, err := srv.store.ListSessions(ctx, srv.now())
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID == row.ID || rows[0].Team != "wk4q7z" {
		t.Fatalf("after the rotation, rows %+v; want one new row with team wk4q7z", rows)
	}
	for _, x := range srv.live.byID {
		if x.Team != "wk4q7z" {
			t.Errorf("the rotated session in memory has team %q", x.Team)
		}
	}
}
