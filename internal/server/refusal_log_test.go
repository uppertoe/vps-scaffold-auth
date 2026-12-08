package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// refusalLines are the records of the log that record a refusal of kind,
// each as proclogtest.Buffer.Text writes it: the level, the msg and the
// attributes in the order of their keys.
func refusalLines(t *testing.T, logs *proclogtest.Buffer, kind string) []string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(logs.Text(t), "\n") {
		if strings.HasPrefix(l, "WARN refused ("+kind+"): ") {
			out = append(out, l)
		}
	}
	return out
}

// Each kind of refusal writes a line: a role guard's refusal of a signed-in
// reader, a post from another origin, an admin post whose form token
// failed, and a guarded path with a dot segment (ASVS V16.3.2, V16.3.3).
// No line holds the session cookie, the form token or the path.
func TestRefusalsAreLogged(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := cardsAdmin(t)
	logs := proclogtest.Capture(t)
	reader := mintSession(t, srv, session.Identity{Email: "nurse@example.com", Groups: "user"}, time.Hour)

	if rec := reader.get("/verify", roleGuard("caffeine", "admin")); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/denied?") {
		t.Fatalf("a reader without the role = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	cross := map[string]string{"Origin": "https://evil.example.org", "Sec-Fetch-Site": "cross-site"}
	if rec := reader.postWith("/logout", url.Values{}, cross); rec.Code != http.StatusForbidden {
		t.Fatalf("a cross-origin sign-out = %d", rec.Code)
	}
	const badToken = "not-the-form-token-0123456789abcdef"
	if rec := admin.postForm("/admin/sessions/end", url.Values{"csrf": {badToken}}); rec.Code != http.StatusForbidden {
		t.Fatalf("a post with a bad form token = %d", rec.Code)
	}
	// A route is logged by its pattern, never its path.
	if rec := admin.postForm("/admin/invitations/987654321/resend", url.Values{"csrf": {badToken}}); rec.Code != http.StatusForbidden {
		t.Fatalf("a resend with a bad form token = %d", rec.Code)
	}
	if rec := admin.postWith("/admin/sessions/end", url.Values{"csrf": {csrfOf(t, admin, "/admin/settings")}}, cross); rec.Code != http.StatusForbidden {
		t.Fatalf("an admin post from another origin = %d", rec.Code)
	}
	dots := roleGuard("notebook", "")
	dots["X-Forwarded-Uri"] = "/secret-token-abcdef/..;/home"
	if rec := reader.get("/verify", dots); rec.Code != http.StatusFound {
		t.Fatalf("a dot segment = %d", rec.Code)
	}

	for kind, want := range map[string][]string{
		refusedRole:           {`refused (role): the reader holds no role in the app that admits them app=caffeine client=10.0.0.1 email=nurse@example.com host=caffeine.example.com reader=person role=admin`},
		refusedOrigin:         {`refused (origin): a post from another origin client=10.0.0.1 origin=https://evil.example.org route=POST /logout sec_fetch_site=cross-site`},
		refusedAdminOrigin:    {`refused (admin origin): a post from another origin client=10.0.0.1 origin=https://evil.example.org route=POST /admin/sessions/end`},
		refusedAdminFormToken: {`refused (admin form token): the form token is missing, expired or not this session's client=10.0.0.1 route=POST /admin/sessions/end`, `route=POST /admin/invitations/{id}/resend`},
		refusedDots:           {`refused (dot segment): a guard the app roles manifest does not allow app=notebook client=10.0.0.1 host=notebook.example.com problem=the path has a dot segment role=user`},
	} {
		lines := refusalLines(t, logs, kind)
		if len(lines) != len(want) {
			t.Errorf("%s: %d lines, want %d: %q", kind, len(lines), len(want), lines)
			continue
		}
		for i, w := range want {
			if !strings.Contains(lines[i], w) {
				t.Errorf("%s: line %q lacks %q", kind, lines[i], w)
			}
		}
	}
	all := logs.String()
	for _, secret := range []string{badToken, "secret-token-abcdef", "987654321", reader.cookies[session.SessionCookie].Value, admin.cookies[session.SessionCookie].Value} {
		if strings.Contains(all, secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
}

// A flood of refusals writes at most refusalLogBurst lines of each kind a
// minute, and one address at most refusalLogPerClient of them, so it cannot
// fill the disk; the next window's first line counts those left out, from
// when the window began, and so does the flush at shutdown. A flood of one
// kind silences no other, and a flood of anonymous posts to /logout does
// not silence an admin page's refusal.
func TestRefusalLogIsBounded(t *testing.T) {
	// Standard build only: uses the admin pages, which the demonstration build does not route.
	standardOnly(t)
	srv, _, admin := cardsAdmin(t)
	logs := proclogtest.Capture(t)
	start := time.Date(2026, 12, 6, 1, 2, 3, 0, time.UTC)
	clock := start
	srv.now = func() time.Time { return clock }
	anon := newClient(t, srv.Handler())
	from := func(ip string) map[string]string {
		return map[string]string{"Origin": "https://evil.example.org", "Sec-Fetch-Site": "cross-site", "X-Forwarded-For": ip}
	}
	for range 3 * refusalLogPerClient {
		anon.postWith("/logout", url.Values{}, from("198.51.100.1"))
	}
	if n := len(refusalLines(t, logs, refusedOrigin)); n != refusalLogPerClient {
		t.Fatalf("one address: %d lines for %d refusals, want %d", n, 3*refusalLogPerClient, refusalLogPerClient)
	}
	for i := range 3 * refusalLogBurst {
		anon.postWith("/logout", url.Values{}, from(fmt.Sprintf("198.51.100.%d", 10+i)))
	}
	if n := len(refusalLines(t, logs, refusedOrigin)); n != refusalLogBurst {
		t.Fatalf("many addresses: %d lines in a minute, want %d", n, refusalLogBurst)
	}
	dots := roleGuard("notebook", "")
	dots["X-Forwarded-Uri"] = "/a/../b"
	anon.get("/verify", dots)
	if n := len(refusalLines(t, logs, refusedDots)); n != 1 {
		t.Errorf("a dot segment after a flood of another kind: %d lines, want 1", n)
	}
	admin.postWith("/admin/sessions/end", url.Values{"csrf": {csrfOf(t, admin, "/admin/settings")}}, from("198.51.100.200"))
	if n := len(refusalLines(t, logs, refusedAdminOrigin)); n != 1 {
		t.Errorf("an admin post from another origin after the flood: %d lines, want 1", n)
	}
	left := 3*refusalLogPerClient + 3*refusalLogBurst - refusalLogBurst
	clock = clock.Add(refusalLogWindow)
	anon.postWith("/logout", url.Values{}, from("198.51.100.1"))
	lines := refusalLines(t, logs, refusedOrigin)
	want := fmt.Sprintf(" unlogged=%d unlogged_since=2026-12-06T01:02:03Z", left)
	if len(lines) != refusalLogBurst+1 || !strings.HasSuffix(lines[len(lines)-1], want) {
		t.Errorf("the next window's first line = %q, want it to end %q", lines[len(lines)-1], want)
	}
	for range refusalLogPerClient + 2 {
		anon.postWith("/logout", url.Values{}, from("198.51.100.1"))
	}
	srv.FlushRefusals()
	want = "WARN refused (origin): more refusals were not logged unlogged=3 unlogged_since=2026-12-06T01:03:03Z"
	if !strings.Contains(logs.Text(t), want+"\n") {
		t.Errorf("the flush did not log %q: %q", want, logs.String())
	}
	before := logs.String()
	srv.FlushRefusals()
	if logs.String() != before {
		t.Error("a second flush logged the same refusals again")
	}
}

// A request value cannot start a line of its own: line breaks and other
// control characters become spaces, and a long value is cut (ASVS V16.4.1).
func TestRefusalLogStripsLineBreaks(t *testing.T) {
	srv, _, _ := cardsAdmin(t)
	logs := proclogtest.Capture(t)
	anon := newClient(t, srv.Handler())
	forged := "https://evil.example.org\r\nrefused (forged): admin signed in x\x00"
	anon.postWith("/logout", url.Values{}, map[string]string{"Origin": forged, "Sec-Fetch-Site": "cross-site\n" + strings.Repeat("x", 500)})
	lines := refusalLines(t, logs, refusedOrigin)
	if len(lines) != 1 || len(refusalLines(t, logs, "forged")) != 0 || !strings.Contains(lines[0], ` origin=https://evil.example.org  refused (forged): admin signed in x  `) || strings.Count(logs.String(), "\n") != 1 {
		t.Fatalf("lines = %q, want one line holding the whole value", strings.Split(logs.String(), "\n"))
	}
	if strings.Contains(lines[0], strings.Repeat("x", maxLogValue+1)) || !strings.Contains(lines[0], "…") {
		t.Errorf("a long value was not cut: %q", lines[0])
	}
	if got := logValue("x\u0080y\u009fz\u200e\u200f\u202a\u202e\u2066\u2069!"); got != "x y z      !" {
		t.Errorf("logValue kept a C1 or bidirectional control: %q", got)
	}
	if got := logValue("a\r\nb\tc\u0085d e"); got != "a  b c d e" {
		t.Errorf("logValue = %q", got)
	}
	if got := logValue("a" + strings.Repeat("é", maxLogValue)); len(got) > maxLogValue+len("…") || !strings.HasSuffix(got, "é…") || !utf8.ValidString(got) {
		t.Errorf("logValue cut a character: %q", got)
	}
}

// A refusal's values are cleaned and cut however they are given: as key
// and value pairs or as slog.Attr values, as strings or other types. A
// number stays a number.
func TestRefusalAttrsCleanEveryForm(t *testing.T) {
	type host string
	long := strings.Repeat("x", 500)
	got := refusalAttrs([]any{
		"a", "1\n2", slog.String("b", "3\u202e4"), "c", host("5\r\n6"),
		slog.Any("d", errors.New("7\n8")), "e", 9, slog.String("f", long), "dangling",
	})
	want := []slog.Attr{
		slog.String("a", "1 2"), slog.String("b", "3 4"), slog.String("c", "5  6"),
		slog.String("d", "7 8"), slog.Int("e", 9), slog.String("f", logValue(long)), slog.String("!BADKEY", "dangling"),
	}
	if len(got) != len(want) {
		t.Fatalf("attrs = %v", got)
	}
	for i, w := range want {
		if a, ok := got[i].(slog.Attr); !ok || !a.Equal(w) {
			t.Errorf("attr %d = %v, want %v", i, got[i], w)
		}
	}
}

// A refusal's value that refers to itself is written by its type rather
// than followed, which would end the process.
func TestRefusalAttrsSurviveACycle(t *testing.T) {
	m := map[string]any{}
	m["m"] = m
	got := refusalAttrs([]any{"m", m})
	if a, ok := got[0].(slog.Attr); !ok || a.Value.String() != "map[string]interface {}" {
		t.Errorf("attrs = %v", got)
	}
}

// An active card refused at its own app's guard, because the guard is not
// allowed, writes one refusal line.
func TestCardRefusedAtItsGuardIsLoggedOnce(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	srv, _, _, _ := reviewServer(t, "")
	token := mintCardFor(t, srv, "Lab 1", "bg_lab", "nd")
	c := newClient(t, srv.Handler())
	c.scan(token)
	logs := proclogtest.Capture(t)
	dots := roleGuard("nd", "")
	dots["X-Forwarded-Uri"] = "/a/../b"
	if rec := c.get("/verify", dots); rec.Code != http.StatusFound {
		t.Fatalf("a card at a guard with a dot segment = %d", rec.Code)
	}
	if n := len(refusalLines(t, logs, refusedDots)); n != 1 {
		t.Errorf("a card at a guard with a dot segment: %d refusal lines, want 1", n)
	}
}
