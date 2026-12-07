//go:build !demo

package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/server"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/passkey/softauthn"
)

const origin = "http://auth.example.com"

// codes keeps the sign-in codes the gateway sends.
type codes struct {
	mu   sync.Mutex
	last string
}

var reCode = regexp.MustCompile(`\b\d{6}\b`)

func (c *codes) Send(_ context.Context, m email.Message) error {
	if code := reCode.FindString(m.Subject); code != "" {
		c.mu.Lock()
		c.last = code
		c.mu.Unlock()
	}
	return nil
}

func (c *codes) code(t *testing.T) string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		c.mu.Lock()
		code := c.last
		c.mu.Unlock()
		if code != "" {
			return code
		}
	}
	t.Fatal("no sign-in code was sent")
	return ""
}

// gateway serves a gateway with passkeys on, where everyone at example.com
// is staff, on an httptest server, and returns a client factory whose
// clients reach it under origin's host name.
func gateway(t *testing.T) (*codes, func() *http.Client) {
	t.Helper()
	dir := t.TempDir()
	manifest := filepath.Join(dir, "app-roles.tsv")
	if err := os.WriteFile(manifest, []byte("demo\tuser\tUser\tapp.{$DOMAIN}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSQLite(filepath.Join(dir, "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	if err := st.CreateGroupOfKind(ctx, "staff", "Staff", store.GroupKindDomain); err != nil {
		t.Fatal(err)
	}
	if err := st.AddGroupDomain(ctx, "staff", "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := st.ApplyRoleChanges(ctx, []store.RoleAssignment{{App: "demo", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		PublicURL:         origin,
		Domain:            "example.com",
		DefaultRedirect:   "https://app.example.com/",
		SessionSecret:     []byte("0123456789abcdef0123456789abcdef"),
		DataEncryptionKey: []byte("fedcba9876543210fedcba9876543210"),
		CookieDomain:      ".example.com",
		CookieInsecure:    true,
		SessionTTL:        time.Hour,
		SessionRenew:      30 * time.Minute,
		OTPTTL:            10 * time.Minute,
		OTPLength:         6,
		OTPMaxAttempts:    5,
		EmailBackend:      "log",
		EmailFrom:         "auth@example.com",
		PasskeysEnabled:   true,
		AppRolesFile:      manifest,
		RateLimitPerEmail: config.RateLimit{Count: 100, Window: time.Minute},
		RateLimitPerIP:    config.RateLimit{Count: 100, Window: time.Minute},
	}
	sent := &codes{}
	srv, err := server.New(cfg, st, sent)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	addr := ts.Listener.Addr().String()
	return sent, func() *http.Client {
		c := softauthn.NewClient()
		d := &net.Dialer{Timeout: 5 * time.Second}
		c.Transport = &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, addr)
		}}
		return c
	}
}

var reHidden = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// signInByCode signs in on a phone with an emailed code and returns the
// session cookie as name=value.
func signInByCode(t *testing.T, c *http.Client, sent *codes, addr string) string {
	t.Helper()
	post := func(path string, page string, field, value string) string {
		form := url.Values{}
		for _, m := range reHidden.FindAllStringSubmatch(page, -1) {
			form.Set(m[1], m[2])
		}
		form.Set(field, value)
		req, _ := http.NewRequest(http.MethodPost, origin+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "null")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("User-Agent", softauthn.PhoneUserAgent)
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var b bytes.Buffer
		b.ReadFrom(res.Body)
		if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusFound {
			t.Fatalf("POST %s: %d: %.300s", path, res.StatusCode, b.String())
		}
		return b.String()
	}
	req, _ := http.NewRequest(http.MethodGet, origin+"/login?rd="+url.QueryEscape("https://app.example.com/"), nil)
	req.Header.Set("User-Agent", softauthn.PhoneUserAgent)
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var login bytes.Buffer
	login.ReadFrom(res.Body)
	res.Body.Close()
	codePage := post("/request", login.String(), "email", addr)
	post("/verify-code", codePage, "code", sent.code(t))
	u, _ := url.Parse(origin)
	for _, ck := range c.Jar.Cookies(u) {
		if strings.Contains(ck.Name, "session") {
			return ck.Name + "=" + ck.Value
		}
	}
	t.Fatal("no session cookie after the sign-in")
	return ""
}

// The command adds a passkey with a fresh session, then signs in with it
// alone, and the cookie it prints is a session the gateway accepts.
func TestRegisterThenSignIn(t *testing.T) {
	for _, computer := range []bool{false, true} {
		name := "phone"
		if computer {
			name = "computer"
		}
		t.Run(name, func(t *testing.T) {
			sent, newClient := gateway(t)
			cookie := signInByCode(t, newClient(), sent, "amy@example.com")
			cred := filepath.Join(t.TempDir(), "cred.json")

			args := []string{"register", "-origin", origin, "-cookie", cookie, "-credential", cred}
			if computer {
				args = append(args, "-computer")
			}
			var out, errOut bytes.Buffer
			if code := run(context.Background(), args, newClient(), &out, &errOut); code != 0 {
				t.Fatalf("register: %d: %s", code, errOut.String())
			}
			if fi, err := os.Stat(cred); err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("the credential file: %v, %v", fi, err)
			}
			saved, err := softauthn.LoadCredential(cred)
			if err != nil || saved.RPID != "auth.example.com" {
				t.Fatalf("the credential: %+v, %v", saved, err)
			}
			// Registering again over the file is refused.
			if code := run(context.Background(), args, newClient(), &out, &errOut); code != 1 {
				t.Fatal("register wrote over an existing credential")
			}

			for i := 0; i < 2; i++ {
				out.Reset()
				errOut.Reset()
				if code := run(context.Background(), []string{"login", "-origin", origin, "-credential", cred, "-rd", "https://app.example.com/"}, newClient(), &out, &errOut); code != 0 {
					t.Fatalf("login %d: %d: %s", i, code, errOut.String())
				}
				session := ""
				for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
					if strings.Contains(line, "session") {
						session = line
					}
				}
				if session == "" {
					t.Fatalf("login printed no session: %q", out.String())
				}
				// The new session opens Your passkeys.
				c := newClient()
				g := &softauthn.Gateway{Origin: origin, Client: c}
				if err := g.SetCookie(session); err != nil {
					t.Fatal(err)
				}
				req, _ := http.NewRequest(http.MethodGet, origin+"/passkeys", nil)
				res, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				if res.StatusCode != http.StatusOK {
					t.Fatalf("Your passkeys with the printed session: %d", res.StatusCode)
				}
			}
			// A credential is used only with the relying party it was
			// registered with.
			wrong := saved
			wrong.RPID = "auth.other.example"
			if err := wrong.Save(cred + ".wrong"); err != nil {
				t.Fatal(err)
			}
			errOut.Reset()
			if code := run(context.Background(), []string{"login", "-origin", origin, "-credential", cred + ".wrong"}, newClient(), &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "relying party") {
				t.Fatalf("login with another relying party: %d: %q", code, errOut.String())
			}
			if computer {
				// A counting authenticator's counter is kept between runs.
				if after, _ := softauthn.LoadCredential(cred); after.Counter != saved.Counter+2 {
					t.Fatalf("counter %d after two sign-ins from %d", after.Counter, saved.Counter)
				}
			}
		})
	}
}

// A session that is not current is refused with a reason.
func TestRegisterNeedsASession(t *testing.T) {
	_, newClient := gateway(t)
	var out, errOut bytes.Buffer
	cred := filepath.Join(t.TempDir(), "cred.json")
	code := run(context.Background(), []string{"register", "-origin", origin, "-cookie", "vps_auth_session=nonsense", "-credential", cred}, newClient(), &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "softpasskey:") {
		t.Fatalf("code %d: %q", code, errOut.String())
	}
	if _, err := os.Lstat(cred); !os.IsNotExist(err) {
		t.Fatal("a credential was written for a refused registration")
	}
}

// register refuses a path that is already taken, a link among them, before
// it adds a passkey.
func TestRegisterRefusesATakenPath(t *testing.T) {
	sent, newClient := gateway(t)
	cookie := signInByCode(t, newClient(), sent, "amy@example.com")
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "cred.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"register", "-origin", origin, "-cookie", cookie, "-credential", link}, newClient(), &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "credential file") {
		t.Fatalf("register over a link: %d: %q", code, errOut.String())
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("register wrote through the link")
	}
}
