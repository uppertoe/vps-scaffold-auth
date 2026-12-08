//go:build demo

package config

import (
	"os"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/demo"
)

// unset removes k from the environment for the test, restoring it after.
func unset(t *testing.T, k string) {
	t.Helper()
	t.Setenv(k, "")
	os.Unsetenv(k)
}

// setDemoValid sets a minimal valid demonstration environment.
func setDemoValid(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		for _, r := range demoRefused {
			if k == r {
				unset(t, k)
			}
		}
		for _, p := range demoRefusedPrefixes {
			if strings.HasPrefix(k, p) {
				unset(t, k)
			}
		}
	}
	t.Setenv("DEMO_MODE", "on")
	t.Setenv("DEMO_DOMAIN", "demo.test")
	t.Setenv("DEMO_FRAME_ORIGIN", "https://www.demo.test")
	t.Setenv("AUTH_PUBLIC_URL", "https://auth.demo.test")
	t.Setenv("DOMAIN", "demo.test")
	t.Setenv("COOKIE_DOMAIN", "demo.test")
	t.Setenv("APP_ROLES_FILE", "/etc/vps-auth/app-roles.tsv")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("DATA_ENCRYPTION_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	t.Setenv("EMAIL_BACKEND", "capture")
	unset(t, "DEFAULT_REDIRECT")
	t.Setenv("DEMO_PERSONAS_LISTEN", "172.30.0.2:8082")
	t.Setenv("DEMO_PERSONAS_SUBNET", "172.30.0.0/24")
	t.Setenv("DEMO_PERSONAS_TOKEN_HASH", testTokenHash)
	unset(t, "DEMO_PERSONAS_TOKEN_HASH_NEXT")
	t.Setenv("DEMO_PERSONA_ROLES_FILE", "/etc/vps-auth/persona-roles.tsv")
	t.Setenv("DEMO_CAPTURE_SMTP", "172.30.0.3:2525")
	unset(t, "DEMO_WORKSPACE_MAX_AGE")
	unset(t, "DEMO_MAX_WORKSPACES")
}

// testTokenHash is the SHA-256 of "demo-token".
const testTokenHash = "7c43ef5ae21d43ce2743f770c68e24def1a43ee2f416d2438410c8af7af2ff2c"

func TestDemoBuildLoadsADemoConfig(t *testing.T) {
	if Build != "demo" {
		t.Fatalf("Build = %q", Build)
	}
	setDemoValid(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.DemoDomain != "demo.test" || c.DemoFrameOrigin != "https://www.demo.test" || len(c.AdminEmails) != 0 {
		t.Errorf("config %q %q %v", c.DemoDomain, c.DemoFrameOrigin, c.AdminEmails)
	}
	// The signing keys, the data key and the restore guard stay allowed.
	t.Setenv("AUTH_SIGNING_KEY", strings.Repeat("ab", 32))
	t.Setenv("RESTORE_GUARD_DIR", t.TempDir())
	t.Setenv("DATA_ENCRYPTION_KEY_PREVIOUS", "")
	if _, err := Load(); err != nil {
		t.Errorf("signing key and restore guard: %v", err)
	}
	t.Setenv("DEFAULT_REDIRECT", "https://www.demo.test/club")
	if _, err := Load(); err != nil {
		t.Errorf("a default redirect under the domain: %v", err)
	}
}

// Every production setting is refused by name, present at all, without its
// value.
func TestDemoBuildRefusesProductionSettings(t *testing.T) {
	names := append([]string{}, demoRefused...)
	for _, p := range demoRefusedPrefixes {
		names = append(names, p+"X")
	}
	names = append(names, "SMTP_HOST", "SMTP_PASSWORD", "RESEND_API_KEY", "MEMBER_READER_TOKEN_ENQUIRIES", "BREAKGLASS_ANY", "GROUP_FEED_ALERT_URL",
		"TOTP_ENABLED", "TOTP_SETUP_CODE", "TOTP_ISSUER")
	for _, name := range names {
		for _, value := range []string{"", "s3cret-value-xyz"} {
			t.Run(name+"="+value, func(t *testing.T) {
				setDemoValid(t)
				t.Setenv(name, value)
				_, err := Load()
				if err == nil || !strings.Contains(err.Error(), name) {
					t.Fatalf("%s=%q: %v", name, value, err)
				}
				if value != "" && strings.Contains(err.Error(), value) {
					t.Errorf("the error echoes the value: %v", err)
				}
			})
		}
	}
	// The list names at least these, which the threat list requires.
	for _, must := range []string{"ADMIN_EMAILS", "SEED_ALLOW", "COOKIE_INSECURE", "NETWORK_RANGES", "MEMBER_READERS_FILE", "GROUP_FEEDS"} {
		found := false
		for _, r := range demoRefused {
			found = found || r == must
		}
		if !found {
			t.Errorf("%s is not refused", must)
		}
	}
}

func TestDemoBuildStartUpRefusals(t *testing.T) {
	cases := []struct{ name, key, value, want string }{
		{"no mode", "DEMO_MODE", "", "DEMO_MODE must be on"},
		{"mode not on", "DEMO_MODE", "true", "DEMO_MODE must be on"},
		{"mode in capitals", "DEMO_MODE", "ON", "DEMO_MODE must be on"},
		{"no domain", "DEMO_DOMAIN", "", "DEMO_DOMAIN must be one of"},
		{"another domain", "DEMO_DOMAIN", "example.com", "DEMO_DOMAIN must be one of"},
		{"a name under a demo domain", "DEMO_DOMAIN", "www.demo.test", "DEMO_DOMAIN must be one of"},
		{"a look-alike domain", "DEMO_DOMAIN", "evilbackbar.run", "DEMO_DOMAIN must be one of"},
		{"public URL elsewhere", "AUTH_PUBLIC_URL", "https://auth.example.com", "AUTH_PUBLIC_URL must be an https URL"},
		{"public URL look-alike", "AUTH_PUBLIC_URL", "https://auth.evildemo.test", "AUTH_PUBLIC_URL must be an https URL"},
		{"public URL over http", "AUTH_PUBLIC_URL", "http://auth.demo.test", "AUTH_PUBLIC_URL must be an https URL"},
		{"domain elsewhere", "DOMAIN", "example.com", "DOMAIN must be DEMO_DOMAIN"},
		{"domain with a separator", "DOMAIN", "evil.com;x.demo.test", "DOMAIN must be DEMO_DOMAIN"},
		{"domain with a comma", "DOMAIN", "evil.com,x.demo.test", "DOMAIN must be DEMO_DOMAIN"},
		{"cookie domain with a separator", "COOKIE_DOMAIN", "evil.com;x.demo.test", "COOKIE_DOMAIN must be DEMO_DOMAIN"},
		{"public URL with a separator", "AUTH_PUBLIC_URL", "https://evil.com;x.demo.test", "AUTH_PUBLIC_URL"},
		{"frame origin with a semicolon", "DEMO_FRAME_ORIGIN", "https://evil.com;x.demo.test", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin with a comma", "DEMO_FRAME_ORIGIN", "https://evil.com,x.demo.test", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin with a quote", "DEMO_FRAME_ORIGIN", "https://evil.com'x.demo.test", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin with a query", "DEMO_FRAME_ORIGIN", "https://www.demo.test?", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin with a fragment", "DEMO_FRAME_ORIGIN", "https://www.demo.test#x", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin with a trailing dot", "DEMO_FRAME_ORIGIN", "https://www.demo.test.", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin not ASCII", "DEMO_FRAME_ORIGIN", "https://wwẉ.demo.test", "DEMO_FRAME_ORIGIN must be"},
		{"default redirect elsewhere", "DEFAULT_REDIRECT", "https://www.example.com/", "DEFAULT_REDIRECT must be"},
		{"default redirect over http", "DEFAULT_REDIRECT", "http://www.demo.test/", "DEFAULT_REDIRECT must be"},
		{"default redirect look-alike", "DEFAULT_REDIRECT", "https://evildemo.test/", "DEFAULT_REDIRECT must be"},
		{"cookie domain elsewhere", "COOKIE_DOMAIN", "example.com", "COOKIE_DOMAIN must be DEMO_DOMAIN"},
		{"cookie domain look-alike", "COOKIE_DOMAIN", ".evildemo.test", "COOKIE_DOMAIN must be DEMO_DOMAIN"},
		{"no frame origin", "DEMO_FRAME_ORIGIN", "", "DEMO_FRAME_ORIGIN must be"},
		{"wildcard frame origin", "DEMO_FRAME_ORIGIN", "https://*.demo.test", "DEMO_FRAME_ORIGIN must be"},
		{"star frame origin", "DEMO_FRAME_ORIGIN", "*", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin elsewhere", "DEMO_FRAME_ORIGIN", "https://www.example.com", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin over http", "DEMO_FRAME_ORIGIN", "http://www.demo.test", "DEMO_FRAME_ORIGIN must be"},
		{"frame origin with a path", "DEMO_FRAME_ORIGIN", "https://www.demo.test/x", "DEMO_FRAME_ORIGIN must be"},
		{"smtp", "EMAIL_BACKEND", "smtp", "EMAIL_BACKEND must be capture"},
		{"resend", "EMAIL_BACKEND", "resend", "EMAIL_BACKEND must be capture"},
		{"log", "EMAIL_BACKEND", "log", "EMAIL_BACKEND must be capture"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setDemoValid(t)
			if tc.value == "" {
				unset(t, tc.key)
			} else {
				t.Setenv(tc.key, tc.value)
			}
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s=%q: %v, want %q", tc.key, tc.value, err, tc.want)
			}
		})
	}
}

// The personas API's listener names one private address inside the given
// network, never a wildcard; the token is given only as its hash.
func TestDemoBuildPersonasAPISettings(t *testing.T) {
	setDemoValid(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.DemoPersonasListen != "172.30.0.2:8082" || c.DemoPersonasSubnet.String() != "172.30.0.0/24" ||
		len(c.DemoPersonasTokenHashes) != 1 || c.DemoWorkspaceMaxAge.Hours() != 2 || c.DemoMaxWorkspaces != 30 {
		t.Errorf("personas settings %+v", c)
	}
	t.Setenv("DEMO_PERSONAS_TOKEN_HASH_NEXT", strings.Repeat("ab", 32))
	if c, err := Load(); err != nil || len(c.DemoPersonasTokenHashes) != 2 {
		t.Errorf("a next token hash: %v", err)
	}
	cases := []struct{ key, value, want string }{
		{"DEMO_PERSONAS_LISTEN", "", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", ":8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "0.0.0.0:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "[::]:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "auth:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "172.30.0.2", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "172.30.0.2:0", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "0.0.0.0.:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "[fe80::1%eth0]:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "[::ffff:0.0.0.0]:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "[::ffff:172.30.0.2]:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "auth.demo.test:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "localhost:8082", "DEMO_PERSONAS_LISTEN must be"},
		{"DEMO_PERSONAS_LISTEN", "172.31.0.2:8082", "DEMO_PERSONAS_SUBNET must be"},
		{"DEMO_PERSONAS_LISTEN", "8.8.8.8:8082", "DEMO_PERSONAS_SUBNET must be"},
		{"DEMO_PERSONAS_SUBNET", "", "DEMO_PERSONAS_SUBNET must be"},
		{"DEMO_PERSONAS_SUBNET", "0.0.0.0/0", "DEMO_PERSONAS_SUBNET must be"},
		{"DEMO_PERSONAS_SUBNET", "172.30.0.2/24", "DEMO_PERSONAS_SUBNET must be"},
		{"DEMO_PERSONAS_SUBNET", "::ffff:172.30.0.0/120", "DEMO_PERSONAS_SUBNET must be"},
		{"DEMO_PERSONAS_TOKEN_HASH", "", "DEMO_PERSONAS_TOKEN_HASH must be"},
		{"DEMO_PERSONAS_TOKEN_HASH", "demo-token", "DEMO_PERSONAS_TOKEN_HASH must be"},
		{"DEMO_PERSONAS_TOKEN_HASH", strings.ToUpper(testTokenHash), "DEMO_PERSONAS_TOKEN_HASH must be"},
		{"DEMO_PERSONAS_TOKEN_HASH_NEXT", testTokenHash, "the same as"},
		{"DEMO_PERSONAS_TOKEN_HASH_NEXT", "xyz", "DEMO_PERSONAS_TOKEN_HASH_NEXT must be"},
		{"DEMO_PERSONA_ROLES_FILE", "", "DEMO_PERSONA_ROLES_FILE must"},
		{"DEMO_WORKSPACE_MAX_AGE", "25h", "DEMO_WORKSPACE_MAX_AGE must"},
		{"DEMO_WORKSPACE_MAX_AGE", "10s", "DEMO_WORKSPACE_MAX_AGE must"},
		{"DEMO_MAX_WORKSPACES", "0", "DEMO_MAX_WORKSPACES must"},
		{"DEMO_MAX_WORKSPACES", "101", "DEMO_MAX_WORKSPACES must"},
		{"DEMO_CAPTURE_SMTP", "", "DEMO_CAPTURE_SMTP must"},
		{"DEMO_CAPTURE_SMTP", "172.30.0.3", "DEMO_CAPTURE_SMTP must"},
		{"DEMO_CAPTURE_SMTP", "smtp.example.com:25", "DEMO_CAPTURE_SMTP must"},
		{"DEMO_CAPTURE_SMTP", "8.8.8.8:25", "DEMO_CAPTURE_SMTP must"},
		{"DEMO_CAPTURE_SMTP", "172.31.0.3:25", "DEMO_CAPTURE_SMTP must"},
		{"DEMO_CAPTURE_SMTP", "172.30.0.3:0", "DEMO_CAPTURE_SMTP must"},
	}
	for _, tc := range cases {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			setDemoValid(t)
			if tc.value == "" {
				unset(t, tc.key)
			} else {
				t.Setenv(tc.key, tc.value)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want %q", err, tc.want)
			}
			if tc.value != "" && len(tc.value) > 20 && strings.Contains(err.Error(), tc.value) {
				t.Errorf("the error echoes the value: %v", err)
			}
		})
	}
}

// A 4-in-6 listen address with a 4-in-6 subnet is refused for being 4-in-6,
// not because the two happen not to match.
func TestDemoBuildRefusesFourInSix(t *testing.T) {
	setDemoValid(t)
	t.Setenv("DEMO_PERSONAS_LISTEN", "[::ffff:172.30.0.2]:8082")
	t.Setenv("DEMO_PERSONAS_SUBNET", "::ffff:172.30.0.0/120")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "DEMO_PERSONAS_LISTEN must be") {
		t.Fatalf("a 4-in-6 listen address: %v", err)
	}
	setDemoValid(t)
	t.Setenv("DEMO_PERSONAS_SUBNET", "::ffff:172.30.0.0/120")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "DEMO_PERSONAS_SUBNET must be") {
		t.Fatalf("a 4-in-6 subnet: %v", err)
	}
}

// The Front desk and the sign-in pages must be one site by the public
// suffix list.
func TestDemoBuildRequiresOneSite(t *testing.T) {
	setDemoValid(t)
	if _, err := Load(); err != nil {
		t.Fatalf("www.demo.test and auth.demo.test: %v", err)
	}
	// DEMO_DOMAIN backbar.run, with the frame on another registrable domain
	// under it is impossible (Under), so the check is tested directly too.
	for _, c := range []struct {
		origin, host string
		ok           bool
	}{
		{"https://www.backbar.run", "auth.backbar.run", true},
		{"https://frontdesk.backbar.run", "backbar.run", true},
		{"https://www.demo.test", "auth.demo.test", true},
		{"https://www.backbar.run", "auth.demo.test", false},
		{"https://evil.example", "auth.backbar.run", false},
		{"https://user.github.io", "other.github.io", false},
	} {
		if err := demo.CheckSameSite(c.origin, c.host); (err == nil) != c.ok {
			t.Errorf("%s and %s: %v, want ok=%v", c.origin, c.host, err, c.ok)
		}
	}
}
