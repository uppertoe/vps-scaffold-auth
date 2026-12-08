package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
)

// A card-use webhook saved with an http address is still called, so a live
// server keeps its notifications, but the operator is warned once per
// process start that each use is sent unencrypted (ASVS V12.3.1): at
// start-up if it is already saved, else at the first card use after it is.
// The URL, which may carry a token, is never logged.
func TestPlainWebhookWarnedOncePerStart(t *testing.T) {
	// Standard build only: break-glass cards are closed in the demonstration build.
	standardOnly(t)
	logged := proclogtest.Capture(t)
	ctx := context.Background()
	srv, _ := testServer(t)
	warnings := func() int { return strings.Count(logged.String(), msgPlainWebhook) }
	use := func(s *Server, label string) {
		t.Helper()
		token := mintCode(t, s, label, "g")
		c := newClient(t, s.Handler())
		if rec := c.postForm("/break", url.Values{"token": {token}}); rec.Code != http.StatusFound {
			t.Fatalf("card use = %d, want a grant", rec.Code)
		}
	}
	restart := func() *Server {
		t.Helper()
		s, err := New(srv.cfg, srv.store, srv.sender)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	// An https webhook, or none, is not warned about.
	if err := srv.store.SaveAppSettings(ctx, 3600, "", "https://hooks.example.com/t0ken"); err != nil {
		t.Fatal(err)
	}
	s := restart()
	use(s, "Lab 1")
	if n := warnings(); n != 0 {
		t.Fatalf("an https webhook was warned about %d times", n)
	}

	// Saved after start-up: warned at the first card use, and only then.
	if err := srv.store.SaveAppSettings(ctx, 3600, "", "http://hooks.example.com/t0ken"); err != nil {
		t.Fatal(err)
	}
	use(s, "Lab 2")
	use(s, "Lab 3")
	if n := warnings(); n != 1 {
		t.Fatalf("an http webhook saved after start-up was warned about %d times, want once", n)
	}

	// Already saved at start-up: warned at start, and not again at a use.
	s = restart()
	if n := warnings(); n != 2 {
		t.Fatalf("an http webhook saved before start-up was warned about %d times in all, want 2", n)
	}
	use(s, "Lab 4")
	if n := warnings(); n != 2 {
		t.Fatalf("a card use after the start-up warning warned again (%d in all)", n)
	}
	if strings.Contains(logged.String(), "t0ken") {
		t.Error("the log carries the webhook's URL")
	}
}
