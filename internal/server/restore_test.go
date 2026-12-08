package server

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func init() {
	// Test directories are not mount points.
	restoreguard.RequireMountPoint = false
}

// restoreWorld is a gateway that can be stopped, have its database put back
// from a backup, and started again, as main does: the store wrapped by the
// guard, and GuardRestores before anything is served.
type restoreWorld struct {
	t      *testing.T
	cfg    *config.Config
	dbPath string
	dir    string
	st     *store.SQLite
	g      *restoreguard.Guard
	srv    *Server
	sender *captureSender
	alerts *alertCapture
}

func newRestoreWorld(t *testing.T) *restoreWorld {
	t.Helper()
	// The standard test server's settings and manifest.
	base, _ := testServerNoStaff(t, nil)
	tmp, err := os.MkdirTemp("", "restore")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	var alerts alertCapture
	base.cfg.NtfyURL = alerts.server(t).URL
	w := &restoreWorld{t: t, alerts: &alerts, cfg: base.cfg, dbPath: filepath.Join(tmp, "auth.db"), dir: filepath.Join(tmp, "guard")}
	if err := os.Mkdir(w.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	w.start()
	seedStaff(t, w.srv, "example.com")
	return w
}

func (w *restoreWorld) start() {
	w.t.Helper()
	st, err := store.OpenSQLite(w.dbPath)
	if err != nil {
		w.t.Fatal(err)
	}
	w.st = st
	w.g = restoreguard.Open(w.dir, st, time.Now)
	w.sender = newCaptureSender()
	srv, err := New(w.cfg, w.g.Wrap(st), w.sender)
	if err != nil {
		w.t.Fatal(err)
	}
	srv.guestsReleasedAt = time.Time{}
	testServers.Store(w.sender, srv)
	if err := srv.GuardRestores(context.Background(), w.g); err != nil {
		w.t.Fatal(err)
	}
	w.srv = srv
}

func (w *restoreWorld) stop() {
	w.t.Helper()
	if err := w.g.Advance(context.Background()); err != nil {
		w.t.Fatal(err)
	}
	w.st.Close()
}

func (w *restoreWorld) backup() string {
	w.t.Helper()
	path := w.dbPath + ".backup"
	db, err := sql.Open("sqlite", "file:"+w.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		w.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, path); err != nil {
		w.t.Fatal(err)
	}
	return path
}

func (w *restoreWorld) restore(path string) {
	w.t.Helper()
	w.stop()
	for _, s := range []string{"", "-wal", "-shm"} {
		os.Remove(w.dbPath + s)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(w.dbPath, data, 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.start()
}

func (w *restoreWorld) restoreEvents() int {
	w.t.Helper()
	ev, err := w.st.ListAdminEvents(context.Background(), 1000, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	n := 0
	for _, e := range ev {
		if e.Action == store.AdminActionRestoreDetected {
			if e.Actor != restoreguard.ActorRestoreDetected {
				w.t.Errorf("the restore's actor is %q", e.Actor)
			}
			n++
		}
	}
	return n
}

// admits reports whether a client holding only tok as its session cookie
// is let through to the staff app.
func (w *restoreWorld) admits(tok string) bool {
	c := newClient(w.t, w.srv.Handler())
	c.cookies[session.SessionCookie] = &http.Cookie{Name: session.SessionCookie, Value: tok}
	return c.get("/verify", guardFor(staffHarnessApp)).Code == http.StatusOK
}

// TestRestoreSignsEveryoneOut is G87's response: a backup put back under the
// gateway is found at the next start, every session ends (a copy of a
// cookie signed out after the backup included), every code, setup code,
// invitation and passkey challenge from before is unusable, the removals
// made since the backup are made again, and the restore is in the admin log
// and alerted to the operators on ntfy, never by email. A later restart is not a restore.
func TestRestoreSignsEveryoneOut(t *testing.T) {
	ctx := context.Background()
	w := newRestoreWorld(t)
	if n := w.restoreEvents(); n != 0 {
		t.Fatalf("a fresh install recorded %d restores", n)
	}

	amy := newClient(t, w.srv.Handler())
	loginAs(t, amy, w.sender, "amy@example.com", nil)
	stolen := amy.cookies[session.SessionCookie].Value
	bob := newClient(t, w.srv.Handler())
	loginAs(t, bob, w.sender, "bob@example.com", nil)
	bobTok := bob.cookies[session.SessionCookie].Value
	// A code sent to cat, not yet used, and an open invitation.
	w.sender.reset()
	cat := newClient(t, w.srv.Handler())
	cat.postForm("/request", url.Values{"email": {"cat@example.com"}})
	catCode := w.sender.code()
	if _, err := w.st.CreateInvitations(ctx, []store.Invitation{{Email: "ivy@partner.org", App: staffHarnessApp, Role: "user", TokenHash: "invite-hash",
		CreatedAt: time.Now(), SentAt: time.Now(), ExpiresAt: time.Now().Add(72 * time.Hour)}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.srv.store.CreatePasskey(ctx, store.Passkey{Email: "amy@example.com", CredentialID: []byte("amy-phone"), PublicKey: []byte{1}, UserHandle: []byte{2}, Alg: -7, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	minted := time.Now().Unix()
	path := w.backup()

	// After the backup: amy signs out everywhere and her passkey is
	// removed; cat uses the code.
	if err := w.srv.endSessions(ctx, "amy@example.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.srv.store.DeletePasskeys(ctx, "amy@example.com"); err != nil {
		t.Fatal(err)
	}
	if rec := cat.postForm("/verify-code", url.Values{"code": {catCode}}); rec.Code != http.StatusFound {
		t.Fatalf("cat's code: %d", rec.Code)
	}
	if w.admits(stolen) {
		t.Fatal("before the restore, amy's signed-out session still admitted")
	}

	time.Sleep(1100 * time.Millisecond) // the restore's cutoff is in a later second than the challenge
	w.restore(path)

	if n := w.restoreEvents(); n != 1 {
		t.Fatalf("%d restores recorded, want 1", n)
	}
	if w.admits(stolen) || w.admits(bobTok) {
		t.Error("a session from before the restore admits")
	}
	if ok, _ := w.st.HasRecentCode(ctx, "cat@example.com", time.Now()); ok {
		t.Error("cat's code, used after the backup, is usable again")
	}
	inv, _ := w.st.ListInvitations(ctx)
	if len(inv) != 1 || inv[0].WithdrawnAt.IsZero() {
		t.Errorf("the open invitation was not withdrawn: %+v", inv)
	}
	if _, ok, _ := w.st.PasskeyByCredentialID(ctx, []byte("amy-phone")); ok {
		t.Error("amy's removed passkey is back")
	}
	if w.srv.challengeAfterRestore(&session.PasskeyChallenge{Minted: minted}) {
		t.Error("a passkey challenge minted before the restore is accepted")
	}
	if !w.srv.challengeAfterRestore(&session.PasskeyChallenge{Minted: time.Now().Unix() + 1}) {
		t.Error("a passkey challenge minted after the restore is refused")
	}
	// The alert is sent detached, so it is waited for.
	waitFor(t, func() bool { return len(w.alerts.all()) == 1 })
	got := w.alerts.all()[0]
	if got.title != restoreguard.MsgEmailSubject {
		t.Errorf("the operators' alert is titled %q", got.title)
	}
	if !strings.Contains(got.body, "signed everyone out") || !strings.Contains(got.body, "the one removal") || !strings.Contains(got.body, "The backup was taken shortly after") {
		t.Errorf("the operators' alert:\n%s", got.body)
	}
	for _, m := range w.sender.notices {
		if m.Subject == restoreguard.MsgEmailSubject {
			t.Errorf("the restore was emailed to %s as well", m.To)
		}
	}

	// Signing in works after it, and a restart is not another restore.
	again := newClient(t, w.srv.Handler())
	loginAs(t, again, w.sender, "amy@example.com", nil)
	tok := again.cookies[session.SessionCookie].Value
	w.stop()
	w.start()
	if n := w.restoreEvents(); n != 1 {
		t.Errorf("a restart recorded another restore (%d)", n)
	}
	if !w.admits(tok) {
		t.Error("a session made after the restore did not survive a restart")
	}
}

// TestChallengeAfterRestoreWithoutARestore: with no restore, every
// challenge is accepted, an old cookie without its minting time included.
func TestChallengeAfterRestoreWithoutARestore(t *testing.T) {
	srv, _ := testServer(t)
	if !srv.challengeAfterRestore(&session.PasskeyChallenge{}) {
		t.Error("a challenge was refused with no restore")
	}
}

// TestRestoreWatchStopsAGatewayWhoseDatabaseWasReplaced: the running
// gateway's check finds a database marked (or replaced) under it, and stops
// the gateway, whose next start responds.
func TestRestoreWatchStopsAGatewayWhoseDatabaseWasReplaced(t *testing.T) {
	was := restoreWatchEvery
	restoreWatchEvery = 10 * time.Millisecond
	t.Cleanup(func() { restoreWatchEvery = was })
	w := newRestoreWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan struct{})
	w.srv.StartRestoreWatch(ctx, w.g, func() { close(stopped) })
	time.Sleep(50 * time.Millisecond)
	select {
	case <-stopped:
		t.Fatal("the watch stopped a gateway whose database was not replaced")
	default:
	}
	if err := w.st.MarkRestored(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not stop the gateway")
	}
	w.st.Close()
	w.start()
	if n := w.restoreEvents(); n != 1 {
		t.Errorf("%d restores recorded after the stop, want 1", n)
	}
}

// The email after a rebuilt host says how far the ledger put back reached.
func TestRestoreEmailAfterARebuild(t *testing.T) {
	srv, _ := testServer(t)
	now := time.Now()
	v := restoreguard.Verdict{Restored: true, Known: true, Partial: true, ReachesTo: now.Add(-20 * time.Minute)}
	text := strings.Join(srv.restoreParas(v, time.Time{}, store.Voided{}, restoreguard.Replayed{Entries: 3, UpTo: 2}, now), "\n")
	if !strings.Contains(text, "The gateway has repeated the two removals recorded up to "+srv.noticeStamp(v.ReachesTo)+". If you removed") {
		t.Errorf("the email:\n%s", text)
	}
	text = strings.Join(srv.restoreParas(v, time.Time{}, store.Voided{}, restoreguard.Replayed{}, now), "\n")
	if !strings.Contains(text, "The gateway has repeated no removals recorded up to") {
		t.Errorf("the email with nothing to repeat:\n%s", text)
	}
}
