package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// refusalLines are the lines of the log that record a refusal of kind.
func refusalLines(logs *lockedBuffer, kind string) []string {
	var out []string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "refused ("+kind+"): ") {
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
	srv, _, admin := cardsAdmin(t)
	logs := logsTo(t)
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
		refusedRole:           {`person "nurse@example.com" holds no role in "caffeine" that admits "admin" on "caffeine.example.com"; client `},
		refusedOrigin:         {`POST /logout from origin "https://evil.example.org", Sec-Fetch-Site "cross-site"; client `},
		refusedAdminOrigin:    {`POST /admin/sessions/end from origin "https://evil.example.org"`},
		refusedAdminFormToken: {`POST /admin/sessions/end: the form token is missing, expired or not this session's; client `, `POST /admin/invitations/{id}/resend: the form token`},
		refusedDots:           {`a guard for app "notebook" role "user" on "notebook.example.com": the path has a dot segment; client `},
	} {
		lines := refusalLines(logs, kind)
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
	srv, _, admin := cardsAdmin(t)
	logs := logsTo(t)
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
	if n := len(refusalLines(logs, refusedOrigin)); n != refusalLogPerClient {
		t.Fatalf("one address: %d lines for %d refusals, want %d", n, 3*refusalLogPerClient, refusalLogPerClient)
	}
	for i := range 3 * refusalLogBurst {
		anon.postWith("/logout", url.Values{}, from(fmt.Sprintf("198.51.100.%d", 10+i)))
	}
	if n := len(refusalLines(logs, refusedOrigin)); n != refusalLogBurst {
		t.Fatalf("many addresses: %d lines in a minute, want %d", n, refusalLogBurst)
	}
	dots := roleGuard("notebook", "")
	dots["X-Forwarded-Uri"] = "/a/../b"
	anon.get("/verify", dots)
	if n := len(refusalLines(logs, refusedDots)); n != 1 {
		t.Errorf("a dot segment after a flood of another kind: %d lines, want 1", n)
	}
	admin.postWith("/admin/sessions/end", url.Values{"csrf": {csrfOf(t, admin, "/admin/settings")}}, from("198.51.100.200"))
	if n := len(refusalLines(logs, refusedAdminOrigin)); n != 1 {
		t.Errorf("an admin post from another origin after the flood: %d lines, want 1", n)
	}
	left := 3*refusalLogPerClient + 3*refusalLogBurst - refusalLogBurst
	clock = clock.Add(refusalLogWindow)
	anon.postWith("/logout", url.Values{}, from("198.51.100.1"))
	lines := refusalLines(logs, refusedOrigin)
	want := fmt.Sprintf("(%d more refused since 2026-12-06T01:02:03Z were not logged)", left)
	if len(lines) != refusalLogBurst+1 || !strings.HasSuffix(lines[len(lines)-1], want) {
		t.Errorf("the next window's first line = %q, want it to end %q", lines[len(lines)-1], want)
	}
	for range refusalLogPerClient + 2 {
		anon.postWith("/logout", url.Values{}, from("198.51.100.1"))
	}
	srv.FlushRefusals()
	want = "refused (origin): 3 more refused since 2026-12-06T01:03:03Z were not logged"
	if !strings.Contains(logs.String(), want+"\n") {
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
	logs := logsTo(t)
	anon := newClient(t, srv.Handler())
	forged := "https://evil.example.org\r\nrefused (forged): admin signed in x\x00"
	anon.postWith("/logout", url.Values{}, map[string]string{"Origin": forged, "Sec-Fetch-Site": "cross-site\n" + strings.Repeat("x", 500)})
	lines := refusalLines(logs, refusedOrigin)
	if len(lines) != 1 || len(refusalLines(logs, "forged")) != 1 || !strings.Contains(lines[0], `"https://evil.example.org  refused (forged): admin signed in x "`) {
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
