//go:build demo

package server

import "testing"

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
