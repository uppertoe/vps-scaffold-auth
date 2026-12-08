package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func TestHasDotSegment(t *testing.T) {
	refuse := []string{
		"/emergency/..;/home", "/emergency/.;/home", "/emergency/..;jsessionid=x/home",
		"/a/../b", "/a/./b", "/..", "/.", "/a/..", "/a/..?x=1",
		"/emergency/%2e%2e;/home", "/emergency/%2E%2e/home", "/emergency/%2e;/home",
		"/emergency/%252e%252e;/home", "/emergency/%252e%252e/home",
		"/emergency%2f..%2fhome", "/emergency%2F..;%2Fhome", "/emergency/..%3b/home",
		"/emergency/..\\home", "/emergency\\..\\home",
		"/emergency/%zz/%2e%2e;/home", "/emergency/%/../home",
		"/emergency/%c0%ae%c0%ae;/home", "/emergency/%C0%AE%c0%ae/home", "/emergency/%u002e%u002e;/home",
		"/emergency/%U002E%u002e/home", "/emergency/\uff0e\uff0e;/home", "/emergency/%ef%bc%8e%ef%bc%8e/home",
		"/emergency/%25c0%25ae%25c0%25ae;/home",
	}
	keep := []string{
		"/", "", "/home", "/emergency/start", "/.well-known/acme-challenge/x",
		"/a/...", "/a/..b", "/a/b..", "/a/.hidden", "/file.tar.gz", "/a;b/c",
		"/search?q=../x", "/search?q=%2e%2e;", "/a/%2e%2ex", "/100%25", "/a%20b",
		"/emergency/%zz", "/a/%2", "/a/%",
		"/a/%c0%aex", "/a/x\uff0e\uff0e", "/a/%u002ex", "/caf%c3%a9", "/a/%u0041",
	}
	for _, u := range refuse {
		if !hasDotSegment(u) {
			t.Errorf("hasDotSegment(%q) = false, want true", u)
		}
	}
	for _, u := range keep {
		if hasDotSegment(u) {
			t.Errorf("hasDotSegment(%q) = true, want false", u)
		}
	}
}

// A request whose path has a dot segment is refused as a request for an
// undeclared app is: a signed-in person, and a card, are sent to the no-access
// page, and a network admits nobody; the same path without the dot segment is
// admitted.
func TestVerifyRefusesDotSegments(t *testing.T) {
	standardOnly(t)
	srv, sender := rolesServer(t, "rdh=10.0.0.0/8")
	mustAssign(t, srv, store.RoleAssignment{App: "nd", Role: "user", Kind: store.AssignNetwork, Ref: "rdh"})
	at := func(uri string) map[string]string {
		h := roleGuard("nd", "")
		h["X-Forwarded-Uri"] = uri
		return h
	}
	anon := newClient(t, srv.Handler())
	if rec := anon.get("/verify", at("/emergency/start")); rec.Code != http.StatusOK {
		t.Fatalf("the network at a plain path = %d, want 200", rec.Code)
	}
	if rec := anon.get("/verify", at("/emergency/..;/home")); rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/login?") {
		t.Errorf("the network at a dot segment = %d to %q, want sign-in", rec.Code, rec.Header().Get("Location"))
	}
	c := newClient(t, srv.Handler())
	loginAs(t, c, sender, "user@example.com", nil)
	if rec := c.get("/verify", at("/emergency/start?x=1")); rec.Code != http.StatusOK {
		t.Fatalf("staff at a plain path = %d, want 200", rec.Code)
	}
	for _, uri := range []string{"/emergency/..;/home", "/emergency/%2e%2e;/home", "/emergency/%252e%252e/home"} {
		rec := c.get("/verify", at(uri))
		if rec.Code != http.StatusFound || !strings.Contains(rec.Header().Get("Location"), "/denied?") {
			t.Errorf("staff at %s = %d to %q, want the no-access page", uri, rec.Code, rec.Header().Get("Location"))
		}
	}
}
