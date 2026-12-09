//go:build !demo

package config

import (
	"strings"
	"testing"
)

// The standard build refuses every DEMO_ setting by name, set to anything or
// to nothing, without echoing its value, before any other setting is read.
func TestStandardBuildRefusesDemoSettings(t *testing.T) {
	if Build != "standard" {
		t.Fatalf("Build = %q", Build)
	}
	for _, name := range []string{"DEMO_MODE", "DEMO_DOMAIN", "DEMO_FRAME_ORIGIN", "DEMO_PERSONAS_TOKEN_HASH", "DEMO_SOMETHING_NEW", "DEMO_"} {
		for _, value := range []string{"on", "", "s3cret-value-xyz"} {
			t.Run(name+"="+value, func(t *testing.T) {
				setValid(t)
				t.Setenv(name, value)
				_, err := Load()
				if err == nil {
					t.Fatal("loaded")
				}
				if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "standard build") {
					t.Errorf("error does not name %s: %v", name, err)
				}
				if value != "" && value != "on" && strings.Contains(err.Error(), value) {
					t.Errorf("error echoes the value: %v", err)
				}
			})
		}
	}
	// A DEMO_ setting is refused even when another setting is also wrong.
	setValid(t)
	t.Setenv("SESSION_SECRET", "short")
	t.Setenv("DEMO_MODE", "on")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "DEMO_MODE") {
		t.Errorf("DEMO_MODE hidden behind another problem: %v", err)
	}
}

// The capture transport does not exist in the standard build.
func TestStandardBuildHasNoCaptureTransport(t *testing.T) {
	setValid(t)
	t.Setenv("EMAIL_BACKEND", "capture")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "EMAIL_BACKEND must be one of: log, smtp, resend") {
		t.Fatalf("EMAIL_BACKEND=capture: %v", err)
	}
}

// EMAIL_FROM is refused when the gateway starts unless it is exactly one
// address with no control or bidirectional characters, for both mail
// transports: a From of only controls would otherwise be sent as an empty
// From, and a list would be sent as it stands.
func TestEmailFromIsOneCleanAddress(t *testing.T) {
	bad := []string{"\x01\x1b", "auth@example.org, eve@example.org", "auth\u202E@example.org", "auth", "auth@example.org\r\nBcc: eve@example.org"}
	set := func(backend, from string) {
		setValid(t)
		t.Setenv("EMAIL_BACKEND", backend)
		t.Setenv("SMTP_HOST", "smtp.example.org")
		t.Setenv("RESEND_API_KEY", "k")
		t.Setenv("EMAIL_FROM", from)
	}
	for _, backend := range []string{"smtp", "resend"} {
		for _, from := range bad {
			set(backend, from)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "EMAIL_FROM must be exactly one address") ||
				!strings.Contains(err.Error(), `"Example Sign-in" <auth@example.org>`) {
				t.Errorf("%s: EMAIL_FROM %q: %v, want the EMAIL_FROM refusal showing the quoted form", backend, from, err)
			}
		}
		for in, want := range map[string]string{
			"Sign-in <auth@example.org>":           "Sign-in <auth@example.org>",
			"Sign-in: Example <auth@example.org>":  `"Sign-in: Example" <auth@example.org>`,
			"Backbar @ Example <auth@example.org>": `"Backbar @ Example" <auth@example.org>`,
			"Sign-in\tExample <auth@example.org>":  `"Sign-in Example" <auth@example.org>`,
		} {
			set(backend, in)
			c, err := Load()
			if err != nil {
				t.Errorf("%s: EMAIL_FROM %q was refused: %v", backend, in, err)
			} else if c.EmailFrom != want {
				t.Errorf("%s: EMAIL_FROM %q is sent as %q, want %q", backend, in, c.EmailFrom, want)
			}
		}
	}
}
