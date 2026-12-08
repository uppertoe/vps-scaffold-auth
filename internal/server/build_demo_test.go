//go:build demo

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A demonstration build refuses to start on a manifest that declares a
// @tenant app, at start (New) and at -check-config, rather than mix its
// persona tenants with workspace roles. A manifest without one is loaded.
func TestDemoBuildRefusesATenantManifest(t *testing.T) {
	dir := t.TempDir()
	with := filepath.Join(dir, "with.tsv")
	without := filepath.Join(dir, "without.tsv")
	if err := os.WriteFile(with, []byte("caffeine\tuser\tUser\tcaffeine.{$DOMAIN}\nledger\tuser\tUser\tledger.{$DOMAIN}\n@tenant\tledger\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(without, []byte("caffeine\tuser\tUser\tcaffeine.{$DOMAIN}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAppRoles(with, "example.com", nil); err == nil || !strings.Contains(err.Error(), "ledger declares @tenant") {
		t.Errorf("start with a @tenant app: %v, want a refusal naming ledger", err)
	}
	if _, err := CheckManifest(with, "example.com", nil); err == nil {
		t.Error("-check-config accepted a @tenant app")
	}
	if _, err := loadAppRoles(without, "example.com", nil); err != nil {
		t.Errorf("start without a @tenant app: %v", err)
	}
}

// A demonstration build has no admin pages and no admin door: each answers
// as an unknown path does, so there is no second step to skip.
func TestDemoBuildHasNoAdminPages(t *testing.T) {
	if adminPages {
		t.Fatal("adminPages is set in the demonstration build")
	}
	srv, _ := testServer(t)
	answersAsUnknown(t, "public listener", srv.Handler(), []string{
		"/admin", "/admin/", "/admin/apps", "/admin/people", "/admin/settings", "/totp", "/totp/setup", "/totp/setup/confirm",
	})
}

// A demonstration build loads a stored session with a workspace as any
// other session, and never deletes it at load: the standard build's
// refusal (G94) must not reach a demonstration gateway, where it would
// sign out every visitor at each start.
func TestDemoBuildLoadsTenantSessions(t *testing.T) {
	if !tenantSessions {
		t.Fatal("tenantSessions is off in the demonstration build")
	}
	srv, _ := testServer(t)
	ctx := context.Background()
	now := srv.now()
	row := store.Session{Hash: []byte("visit-token-hash"), Email: "alex.morgan.k4q7za@demo.example.invalid", Tenant: "wk4q7zabc",
		SignedIn: now, Renewed: now, TTL: time.Hour, Expires: now.Add(time.Hour), LastSeen: now}
	id, err := srv.store.CreateSession(ctx, row)
	if err != nil {
		t.Fatal(err)
	}
	live, err := loadSessions(ctx, srv.store, now)
	if err != nil {
		t.Fatal(err)
	}
	if live.tenantRows != 0 || live.byID[id] == nil || live.byID[id].Tenant != "wk4q7zabc" {
		t.Fatalf("the session with a workspace was not loaded as it is (refused %d)", live.tenantRows)
	}
	rows, err := srv.store.ListSessions(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range rows {
		found = found || (x.ID == id && x.Tenant == "wk4q7zabc")
	}
	if !found {
		t.Fatal("the load deleted the session with a workspace")
	}
	var got []string
	srv.live = live
	srv.warnTenantRows(func(f string, a ...any) { got = append(got, f) })
	if len(got) != 0 {
		t.Errorf("a demonstration build warned about its own sessions: %q", got)
	}
}
