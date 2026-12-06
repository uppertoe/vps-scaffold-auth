package server

import (
	"bytes"
	"context"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// deleteFailStore fails every deletion of sessions while fail is set.
type deleteFailStore struct {
	store.Store
	fail atomic.Bool
}

func (f *deleteFailStore) DeleteSessions(ctx context.Context, ids []int64) error {
	if f.fail.Load() {
		return errUnreachable
	}
	return f.Store.DeleteSessions(ctx, ids)
}

// storedSessions counts the person's rows in the database itself.
func storedSessions(t *testing.T, srv *Server, email string) int {
	t.Helper()
	rows, err := srv.store.ListSessions(context.Background(), srv.now())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, x := range rows {
		if x.Email == email {
			n++
		}
	}
	return n
}

const signOutRD = "https://app.example.com/"

// When the gateway cannot end the session being signed out, it says so with
// a 503 and a button to try again, and leaves the cookie and the session as
// they were: the person is still signed in, and is told so. Once the store
// recovers, the retry signs out exactly as an ordinary sign-out does, and the
// session is gone from memory and the database. Pressing the button twice is
// harmless.
func TestSignOutFailureKeepsThePersonSignedIn(t *testing.T) {
	srv, sender := testServer(t)
	guard := anyGuard(t, srv)
	log.SetOutput(&bytes.Buffer{})
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	other := mintSession(t, srv, session.Identity{Email: "user@example.com", Groups: "user"}, time.Hour)
	fs := &deleteFailStore{Store: srv.store}
	srv.store = fs
	ck := c.cookies[session.SessionCookie]

	fs.fail.Store(true)
	for i := range 2 { // a double submit while it fails changes nothing either
		rec := c.postForm("/logout", url.Values{"rd": {signOutRD}})
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("submit %d: a failed sign-out answered %d, want 503", i+1, rec.Code)
		}
		if got := rec.Header().Values("Set-Cookie"); len(got) != 0 {
			t.Errorf("submit %d: a failed sign-out set cookies %q; want the cookie kept and no sign-out mark", i+1, got)
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Errorf("submit %d: a failed sign-out redirected to %q", i+1, loc)
		}
		body := html.UnescapeString(rec.Body.String())
		for _, want := range []string{
			"<h1>We have not signed you out</h1>",
			"We have not been able to sign you out. Please try again in a moment.",
			`<form method="post" action="/logout"><input type="hidden" name="rd" value="` + signOutRD + `"><button type="submit">Try again</button></form>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("submit %d: the page lacks %q:\n%s", i+1, want, body)
			}
		}
		if strings.Contains(body, "Back to sign in") {
			t.Errorf("submit %d: the page offers to sign in, though the person is signed in", i+1)
		}
	}
	if c.cookies[session.SessionCookie] != ck {
		t.Fatal("the browser lost its cookie")
	}
	if rec := c.get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("after the failed sign-out, /verify = %d, want the session still valid", rec.Code)
	}
	if n, m := liveCount(srv, "user@example.com"), storedSessions(t, srv, "user@example.com"); n != 2 || m != 2 {
		t.Errorf("after the failed sign-out: %d in memory, %d stored; want both sessions kept", n, m)
	}

	// The retry posts the page's own form: rd, as the ordinary sign-out does.
	fs.fail.Store(false)
	rec := c.postForm("/logout", url.Values{"rd": {signOutRD}})
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusFound || loc != "https://auth.example.com/login?rd=https%3A%2F%2Fapp.example.com%2F" {
		t.Errorf("the retry = %d to %q, want the sign-in page with rd", rec.Code, loc)
	}
	var cleared, marked bool
	for _, line := range rec.Header().Values("Set-Cookie") {
		cleared = cleared || strings.HasPrefix(line, session.SessionCookie+"=;")
		marked = marked || strings.HasPrefix(line, "vps_signed_out=")
	}
	if !cleared || !marked {
		t.Errorf("the retry: cookie cleared %v, sign-out mark %v; want both: %q", cleared, marked, rec.Header().Values("Set-Cookie"))
	}
	if _, ok := readWith(srv, ck); ok {
		t.Error("the signed-out session still reads")
	}
	if n, m := liveCount(srv, "user@example.com"), storedSessions(t, srv, "user@example.com"); n != 1 || m != 1 {
		t.Errorf("after the retry: %d in memory, %d stored; want only the other device's session", n, m)
	}

	// The same button pressed again, with the old cookie: harmless, and the
	// other device stays signed in.
	again := clientWith(t, srv, ck)
	if rec := again.postForm("/logout", url.Values{"rd": {signOutRD}}); rec.Code != http.StatusFound {
		t.Errorf("a second submit answered %d, want the ordinary 302", rec.Code)
	}
	if rec := other.get("/verify", guard); rec.Code != http.StatusOK {
		t.Errorf("the other device was signed out: %d", rec.Code)
	}
}

// The refusals in /verify still clear the cookie when the session cannot be
// deleted: a refused session admits nobody, and is refused again.
func TestRefusalStillClearsTheCookieWhenTheDeleteFails(t *testing.T) {
	srv, _ := testServer(t)
	guard := anyGuard(t, srv)
	log.SetOutput(&bytes.Buffer{})
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	c := mintSession(t, srv, session.Identity{Email: "user@example.com", Groups: "user", Kind: "future-kind"}, time.Hour)
	fs := &deleteFailStore{Store: srv.store}
	srv.store = fs
	ck := c.cookies[session.SessionCookie]
	fs.fail.Store(true)
	for i := range 2 {
		rec := clientWith(t, srv, ck).get("/verify", guard)
		if rec.Code != http.StatusFound {
			t.Errorf("request %d: a session of an unknown kind answered %d, want a redirect to sign in", i+1, rec.Code)
		}
	}
}
