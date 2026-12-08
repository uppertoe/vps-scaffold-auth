//go:build !demo

package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseGroupFeeds(t *testing.T) {
	t.Setenv("GROUP_FEED_TOKEN_RDH_ADVISERS", "0123456789abcdef0123")
	feeds, err := parseGroupFeeds("rdh-advisers=https://roster.example.org/feeds/advisers.json", false)
	if err != nil || len(feeds) != 1 || feeds[0].Group != "rdh-advisers" || feeds[0].Token == "" {
		t.Fatalf("feeds = %+v, err = %v", feeds, err)
	}
	bad := []struct {
		raw  string
		http bool
	}{
		{"rdh-advisers=http://roster.example.org/x", false},          // plain http
		{"rdh-advisers=https://user:pw@roster.example.org/x", false}, // userinfo
		{"admin=https://roster.example.org/x", false},                // reserved
		{"Bad Name=https://roster.example.org/x", false},             // splits into junk
		{"no-token=https://roster.example.org/x", false},             // token missing
		{"rdh-advisers=https://a.example.org/x rdh-advisers=https://b.example.org/x", false},
	}
	for _, b := range bad {
		if _, err := parseGroupFeeds(b.raw, b.http); err == nil {
			t.Errorf("accepted %q", b.raw)
		}
	}
	if _, err := parseGroupFeeds("rdh-advisers=http://roster.localhost/x", true); err != nil {
		t.Errorf("http refused in dev: %v", err)
	}
}

func TestNtfyToken(t *testing.T) {
	setValid(t)
	t.Setenv("NTFY_TOKEN", "tk_abc")
	if _, err := Load(); err == nil {
		t.Error("token without a URL was accepted")
	}
	t.Setenv("NTFY_URL", "https://ntfy.example.com/alerts")
	c, err := Load()
	if err != nil || c.NtfyToken != "tk_abc" {
		t.Fatalf("token with URL = %+v, %v", c, err)
	}
	t.Setenv("NTFY_TOKEN", "tk_a bc")
	if _, err := Load(); err == nil {
		t.Error("token with whitespace was accepted")
	}
}

func TestFeedAutoApplyAfter(t *testing.T) {
	setValid(t)
	if c, err := Load(); err != nil || c.FeedAutoApplyAfter != 0 {
		t.Fatalf("default = %v, %v; want off", c.FeedAutoApplyAfter, err)
	}
	t.Setenv("GROUP_FEED_AUTO_APPLY_AFTER", "12h")
	if c, err := Load(); err != nil || c.FeedAutoApplyAfter != 12*time.Hour {
		t.Fatalf("12h = %v, %v", c.FeedAutoApplyAfter, err)
	}
	for _, v := range []string{"30m", "0", "soon", "-1h"} {
		t.Setenv("GROUP_FEED_AUTO_APPLY_AFTER", v)
		if _, err := Load(); err == nil {
			t.Errorf("GROUP_FEED_AUTO_APPLY_AFTER=%q accepted", v)
		}
	}
}

func TestFeedRotating(t *testing.T) {
	setValid(t)
	t.Setenv("GROUP_FEED_TOKEN_RDH_RELIEVERS", "0123456789abcdef0123")
	t.Setenv("GROUP_FEED_TOKEN_RDH_ADVISERS", "0123456789abcdef0123")
	t.Setenv("GROUP_FEEDS", "rdh-relievers=https://roster.example.org/r.json rdh-advisers=https://roster.example.org/c.json")
	t.Setenv("GROUP_FEED_ROTATING", "rdh-relievers")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range c.GroupFeeds {
		if f.Rotating != (f.Group == "rdh-relievers") {
			t.Errorf("%s rotating = %v", f.Group, f.Rotating)
		}
	}
	t.Setenv("GROUP_FEED_ROTATING", "rdh-relievers rdh-fellows")
	if _, err := Load(); err == nil {
		t.Error("a rotating group with no feed was accepted")
	}
}

// Every alert for an operator goes to NTFY_URL. A production gateway refuses
// to start without it, so that no alert is dropped for want of a topic; the
// dev flag lets it start, and each alert is then logged at error level.
func TestNtfyURLIsRequiredInProduction(t *testing.T) {
	setValid(t)
	t.Setenv("COOKIE_INSECURE", "false")
	t.Setenv("EMAIL_BACKEND", "smtp")
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("EMAIL_FROM", "auth@example.com")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "NTFY_URL must be set") {
		t.Fatalf("Load with no NTFY_URL = %v, want a refusal that names NTFY_URL", err)
	}
	t.Setenv("NTFY_URL", "http://ntfy.example.com/alerts")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "NTFY_URL must be an https URL") {
		t.Errorf("an http topic outside dev = %v, want refused", err)
	}
	t.Setenv("NTFY_URL", "https://ntfy.example.com/alerts")
	c, err := Load()
	if err != nil || c.NtfyURL != "https://ntfy.example.com/alerts" {
		t.Fatalf("Load with NTFY_URL = %+v, %v", c, err)
	}
	// Dev: no topic is allowed.
	t.Setenv("NTFY_URL", "")
	t.Setenv("COOKIE_INSECURE", "true")
	t.Setenv("EMAIL_BACKEND", "log")
	if _, err := Load(); err != nil {
		t.Errorf("dev with no NTFY_URL = %v, want it to start", err)
	}
}

// The old per-feature alert settings are retired, and named at start-up.
func TestGroupFeedAlertSettingsAreRetired(t *testing.T) {
	setValid(t)
	t.Setenv("GROUP_FEED_ALERT_URL", "https://ntfy.example.com/old")
	c, err := Load()
	if err != nil || c.NtfyURL != "" {
		t.Fatalf("Load = %+v, %v; the old setting must not be read", c, err)
	}
	found := false
	for _, n := range c.RetiredSet {
		found = found || n == "GROUP_FEED_ALERT_URL"
	}
	if !found {
		t.Errorf("RetiredSet = %v, want GROUP_FEED_ALERT_URL named", c.RetiredSet)
	}
}
