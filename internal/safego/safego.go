// Package safego runs the gateway's background work so that a panic in it
// is logged and recovered rather than ending the process (ASVS V16.5.4).
// An HTTP handler's panic is recovered by net/http; a panic on any other
// goroutine would stop the gateway, and with it forward_auth for every
// gated site.
package safego

import (
	"fmt"
	"log/slog"
	"runtime/debug"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
)

// Go runs f on a new goroutine, as Run does. Every goroutine the gateway
// starts outside net/http goes through it.
func Go(what string, f func()) {
	go Run(what, f)
}

// Run calls f and recovers a panic in it, logging what was running, the
// panic and the stack. It reports whether f panicked. Anything f holds
// must be released by f's own deferred calls, which run before the panic
// reaches Run. A loop calls Run for each round, so one round's panic does
// not end the loop.
func Run(what string, f func()) (panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			// The panic's value may carry a request's or the database's
			// value, so it is cleaned; the stack is the program's own and
			// keeps its lines, which JSON escapes. The message keeps the
			// words "panic in <what>, recovered: " that the server
			// platform's alert matches.
			slog.Error("panic in "+what+", recovered: "+logsafe.Err(fmt.Errorf("%v", r)),
				"task", what, proclog.StackKey, string(debug.Stack()))
		}
	}()
	f()
	return false
}
