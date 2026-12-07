package server

import (
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

// standardOnly skips a test of the standard build's behaviour, such as the
// admin pages or the administrators' second step, when the tests run in the
// demonstration build (go test -tags demo), which has neither.
func standardOnly(t *testing.T) {
	t.Helper()
	if config.Build != "standard" {
		t.Skip("a test of the standard build")
	}
}
