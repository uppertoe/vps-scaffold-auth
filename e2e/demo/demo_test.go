//go:build e2e

// Package demo tests the demonstration build end to end, through the
// production Caddy: that Caddy cannot reach the personas API (P14), and that
// a persona signs in from a handoff to the club app with its workspace as
// the tenant. Run it with scripts/e2e-demo.sh, not directly.
package demo

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	personasAPI = "http://172.30.0.2:8082"
	captureHTTP = "http://172.30.0.3:8025"
	frontDesk   = "https://www.demo.test"
)

// compose runs a command in a service's container and returns its output
// and whether it succeeded.
func compose(t *testing.T, service string, args ...string) (string, bool) {
	t.Helper()
	parts := strings.Fields(os.Getenv("E2E_COMPOSE"))
	cmd := exec.Command(parts[0], append(append(parts[1:], "exec", "-T", service), args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// api calls the personas API from the Front desk's place on its network.
func api(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	out, ok := compose(t, "frontdesk", "/stub", "call", method, personasAPI+path, os.Getenv("E2E_PERSONAS_TOKEN"), body)
	if !ok {
		t.Fatalf("%s %s: %s", method, path, out)
	}
	status, rest, _ := strings.Cut(out, "\n")
	code := 0
	for _, c := range strings.TrimSpace(status) {
		code = code*10 + int(c-'0')
	}
	return code, rest
}

// P14: Caddy's container cannot reach the personas API, or the capture
// listener, while the Front desk's place on its network can.
func TestCaddyCannotReachThePersonasListener(t *testing.T) {
	for _, u := range []string{personasAPI + "/v1/demo/workspaces", captureHTTP + "/last"} {
		if out, ok := compose(t, "caddy", "wget", "-T", "3", "-q", "-O-", u); ok {
			t.Errorf("Caddy reached %s: %s", u, out)
		}
	}
	if out, ok := compose(t, "frontdesk", "/stub", "probe", personasAPI+"/v1/demo/workspaces"); !ok || strings.TrimSpace(out) != "401" {
		t.Fatalf("the Front desk's place could not reach the personas API (%q); the check above proves nothing", out)
	}
}

// browser is an HTTPS client that reaches every *.demo.test host through
// the stack's Caddy, trusting its local CA, and keeps cookies.
func browser(t *testing.T) *http.Client {
	t.Helper()
	pem, err := os.ReadFile(os.Getenv("E2E_CA"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	addr := "127.0.0.1:" + os.Getenv("E2E_PORT")
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar:     jar,
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func post(t *testing.T, c *http.Client, u, origin string, form url.Values) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	// What a browser sends: same-origin from the sign-in host's own page,
	// same-site from the Front desk's.
	if origin == "https://auth.demo.test" {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	} else {
		req.Header.Set("Sec-Fetch-Site", "same-site")
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func body(res *http.Response) string {
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return string(b)
}

type workspace struct {
	ID       string `json:"workspace"`
	Personas []struct {
		UID     string `json:"uid"`
		Name    string `json:"name"`
		Address string `json:"address"`
	} `json:"personas"`
}

func newWorkspace(t *testing.T) workspace {
	t.Helper()
	code, out := api(t, "POST", "/v1/demo/workspaces", "")
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, out)
	}
	var ws workspace
	if err := json.Unmarshal([]byte(out), &ws); err != nil {
		t.Fatal(err)
	}
	return ws
}

func handoff(t *testing.T, ws workspace, i int) string {
	t.Helper()
	code, out := api(t, "POST", "/v1/demo/workspaces/"+ws.ID+"/handoffs", `{"uid":"`+ws.Personas[i].UID+`","rd":"https://club.demo.test/"}`)
	if code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", code, out)
	}
	var h struct{ Handoff string }
	json.Unmarshal([]byte(out), &h)
	return h.Handoff
}

var codeRE = regexp.MustCompile(`OTP-Token: "([0-9]+)"`)

// A persona signs in from a handoff to the club app, with its workspace as
// the tenant; the handoff works once, only from the Front desk's origin,
// and the sign-in pages may be framed only by the Front desk.
func TestPersonaSignsInFromAHandoff(t *testing.T) {
	ws := newWorkspace(t)
	alex := ws.Personas[0]
	b := browser(t)

	h := handoff(t, ws, 0)
	for name, origin := range map[string]string{"no Origin": "", "Origin null": "null", "another site": "https://evil.example", "the app": "https://club.demo.test"} {
		if res := post(t, b, "https://auth.demo.test/demo/start", origin, url.Values{"h": {h}}); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: /demo/start answered %d", name, res.StatusCode)
		} else {
			res.Body.Close()
		}
	}
	res := post(t, b, "https://auth.demo.test/demo/start", frontDesk, url.Values{"h": {h}})
	page := body(res)
	if res.StatusCode != http.StatusOK || !strings.Contains(page, alex.Name) || !strings.Contains(page, alex.Address) {
		t.Fatalf("the persona's page: %d %.400s", res.StatusCode, page)
	}
	if fa := res.Header.Get("Content-Security-Policy"); !strings.Contains(fa, "frame-ancestors "+frontDesk) || strings.Contains(fa, "frame-ancestors 'none'") {
		t.Errorf("the sign-in page's frame-ancestors: %q", fa)
	}
	if xfo := res.Header.Values("X-Frame-Options"); len(xfo) != 0 {
		t.Errorf("the demonstration build sent X-Frame-Options %q", xfo)
	}
	for _, c := range res.Cookies() {
		if c.SameSite == http.SameSiteNoneMode {
			t.Errorf("cookie %s is SameSite=None", c.Name)
		}
	}
	// The handoff works once.
	if again := post(t, b, "https://auth.demo.test/demo/start", frontDesk, url.Values{"h": {h}}); again.StatusCode != http.StatusGone {
		t.Errorf("a used handoff answered %d", again.StatusCode)
	} else {
		again.Body.Close()
	}

	res = post(t, b, "https://auth.demo.test/demo/send", "https://auth.demo.test", url.Values{})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/demo/code" {
		t.Fatalf("/demo/send: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	res.Body.Close()
	var mail string
	for range 50 {
		out, _ := compose(t, "frontdesk", "/stub", "call", "GET", captureHTTP+"/last?to="+url.QueryEscape(alex.Address), "", "")
		if mail = strings.TrimPrefix(out, "200\n"); codeRE.MatchString(mail) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	m := codeRE.FindStringSubmatch(mail)
	if m == nil {
		t.Fatalf("no code arrived for %s: %.300s", alex.Name, mail)
	}
	if n := strings.Count(mail, "X-Backbar-Workspace: "); n != 1 || !strings.Contains(mail, "X-Backbar-Workspace: "+ws.ID+"\r\n") {
		t.Errorf("the message names its workspace %d times: %.300s", n, mail)
	}

	// A refresh of the code page sends no second code.
	get, _ := http.NewRequest(http.MethodGet, "https://auth.demo.test/demo/code", nil)
	if r2, err := b.Do(get); err != nil || r2.StatusCode != http.StatusOK || r2.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("the code page: %v %v", r2, err)
	} else {
		r2.Body.Close()
	}

	res = post(t, b, "https://auth.demo.test/verify-code", "https://auth.demo.test", url.Values{"code": {m[1]}, "rd": {"https://club.demo.test/"}})
	if loc := res.Header.Get("Location"); res.StatusCode/100 != 3 || !strings.HasPrefix(loc, "https://club.demo.test/") {
		t.Fatalf("/verify-code: %d to %q", res.StatusCode, loc)
	}
	res.Body.Close()

	app, _ := http.NewRequest(http.MethodGet, "https://club.demo.test/", nil)
	res, err := b.Do(app)
	if err != nil {
		t.Fatal(err)
	}
	echo := body(res)
	if res.StatusCode != http.StatusOK || !strings.Contains(echo, "Remote-User: "+alex.Address) {
		t.Fatalf("the club app: %d %.400s", res.StatusCode, echo)
	}
	if tenant := tenantIn(t, echo); tenant != ws.ID {
		t.Errorf("the assertion's tenant is %q, want %q", tenant, ws.ID)
	}

	// Revoking the workspace signs the persona out of the app.
	if code, out := api(t, "POST", "/v1/demo/workspaces/"+ws.ID+"/revoke", ""); code != http.StatusOK {
		t.Fatalf("revoke: %d %s", code, out)
	}
	res, err = b.Do(app)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode == http.StatusOK {
		t.Error("the persona reached the app after the workspace was revoked")
	}
}

func tenantIn(t *testing.T, echo string) string {
	t.Helper()
	for _, line := range strings.Split(echo, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), "Remote-Assertion: ")
		if !ok {
			continue
		}
		parts := strings.Split(v, ".")
		if len(parts) != 3 {
			continue
		}
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var c struct{ Tenant string }
		json.Unmarshal(raw, &c)
		return c.Tenant
	}
	t.Fatal("the app received no Remote-Assertion")
	return ""
}
