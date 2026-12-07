//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestSmokeSession is the deploy check as the platform's hook makes it: the
// command inside the gateway's container mints a smoke session over
// loopback, the gateway's sign-in page answers through Caddy, and every
// guard, through the production snippets, refuses the session with the
// denial page. The mint itself is not reachable through Caddy.
func TestSmokeSession(t *testing.T) {
	if networkPass() {
		t.Skip("runs in the main pass only; see TestNetworkGates")
	}
	cmd := exec.Command(composeArgs[0], append(composeArgs[1:], "exec", "-T", "auth", "/app", "-smoke-session")...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v: %v\n%s", cmd.Args, err, out)
	}
	if strings.Count(string(out), "\n") != 1 {
		t.Fatalf("the command printed %q, want one line", out)
	}
	var a struct {
		Cookie    string `json:"cookie"`
		Value     string `json:"value"`
		Expires   string `json:"expires"`
		PublicURL string `json:"public_url"`
	}
	if err := json.Unmarshal(out, &a); err != nil {
		t.Fatalf("the command printed %q: %v", out, err)
	}
	// The command names the cookie the gateway sets: __Secure- prefixed
	// over TLS cookies, and plain where the stack runs with
	// COOKIE_INSECURE, as this pass does.
	if (a.Cookie != cookieKey && a.Cookie != "__Secure-"+cookieKey) || a.Value == "" || a.PublicURL != authHost {
		t.Fatalf("answer %+v", a)
	}
	exp, err := time.Parse(time.RFC3339, a.Expires)
	if err != nil || exp.Before(time.Now().Add(time.Minute)) || exp.After(time.Now().Add(2*time.Minute+5*time.Second)) {
		t.Fatalf("expires %q, want about two minutes on", a.Expires)
	}

	// Probe A: the gateway's own host, with no cookie.
	if r := newBrowser(t).get(a.PublicURL+"/login", nil); r.status != http.StatusOK {
		t.Errorf("probe A: %s/login = %d, want 200", a.PublicURL, r.status)
	}

	// Probe B, at every kind of guard: a role, a role guests hold, a role
	// nobody holds, the static role gate and the person gate.
	cookie := map[string]string{"Cookie": a.Cookie + "=" + a.Value}
	for _, host := range []string{"app", "open", "editors", "static", "person"} {
		r := newBrowser(t).get("https://"+host+"."+domain+"/", cookie)
		if r.status != http.StatusFound || !strings.HasPrefix(r.location(), a.PublicURL+"/denied?") {
			t.Errorf("probe B at %s: %d to %q, want 302 to %s/denied?", host, r.status, r.location(), a.PublicURL)
		}
		if strings.Contains(r.location(), "rp=1") || strings.Contains(r.body, "Hostname:") {
			t.Errorf("probe B at %s: refused as a card, or reached the app", host)
		}
		if len(r.setCookies(a.Cookie)) != 0 {
			t.Errorf("probe B at %s: the refusal set the session cookie", host)
		}
	}

	// The gateway's own pages read the smoke session as no session.
	for _, path := range []string{"/", "/sessions", "/welcome"} {
		got, want := newBrowser(t).get(a.PublicURL+path, cookie), newBrowser(t).get(a.PublicURL+path, nil)
		if got.status != want.status || got.location() != want.location() {
			t.Errorf("%s with the smoke cookie: %d to %q; with none: %d to %q", path, got.status, got.location(), want.status, want.location())
		}
	}

	// The mint answers no request that comes through Caddy. On the
	// gateway's own host the answer is a refusal. A public app's host
	// reaches only that app (an echo server here, which answers 200 to
	// anything), so there the test is that no mint answer comes back.
	if r := newBrowser(t).do(http.MethodPost, a.PublicURL+"/smoke-session", nil, nil); r.status == http.StatusOK || strings.Contains(r.body, `"value"`) {
		t.Errorf("POST %s/smoke-session through Caddy = %d %.200q, want refused", a.PublicURL, r.status, r.body)
	}
	if r := newBrowser(t).do(http.MethodPost, "https://public."+domain+"/smoke-session", nil, nil); strings.Contains(r.body, `"value"`) || strings.Contains(r.body, `"cookie"`) {
		t.Errorf("POST https://public.%s/smoke-session through Caddy returned a mint answer: %.200q", domain, r.body)
	}
	// Nor from Caddy's own container on the gateway's network.
	if out := fetchFrom(t, "caddy", "http://auth:8080/smoke-session", "X-Probe: e2e"); strings.Contains(out, "HTTP/1.1 200") {
		t.Errorf("Caddy's container reached the mint:\n%s", out)
	}
}
