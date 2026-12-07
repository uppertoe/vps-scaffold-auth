//go:build !demo

package server

import (
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

// The standard build has no demonstration route on the public listener or
// the members listener.
func TestStandardBuildHasNoDemoRoutes(t *testing.T) {
	srv, _ := testServer(t)
	answersAsUnknown(t, "public listener", srv.Handler(), demoPaths)
	answersAsUnknown(t, "members listener", srv.MembersHandler(), demoPaths)
	if !adminPages {
		t.Fatal("the standard build has no admin pages")
	}
}

// demoPaths are the demonstration build's routes, present and planned. The
// standard build must answer every one as an unknown path, on every
// listener.
var demoPaths = []string{
	"/demo", "/demo/", "/demo/send", "/demo/start", "/demo/code", "/demo/x",
	"/v1/demo", "/v1/demo/workspaces", "/v1/demo/workspaces/wabc", "/v1/demo/workspaces/wabc/revoke",
}

// The standard build names itself standard, and standardOnly runs the test
// it guards, so that no mis-set build value can skip the standard suite.
func TestStandardOnlyRunsInTheStandardBuild(t *testing.T) {
	if config.Build != "standard" {
		t.Fatalf("config.Build = %q in the standard build", config.Build)
	}
	ran := false
	t.Run("guarded", func(t *testing.T) {
		standardOnly(t)
		ran = true
	})
	if !ran {
		t.Fatal("standardOnly skipped a test in the standard build")
	}
}
