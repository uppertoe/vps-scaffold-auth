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
