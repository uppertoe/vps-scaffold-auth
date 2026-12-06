package safego

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
)

// alertPattern is the server platform's ntfy alert on the gateway's log. A
// change that stops it matching the panic line silences the alert.
var alertPattern = regexp.MustCompile(`panic in [^,]+, recovered: `)

// A panic in background work is recovered and logged with what was
// running, the panic and the stack, in one JSON line; the work's own
// deferred calls run first, so it releases what it holds. Work that
// returns is not logged.
func TestRunRecoversAndLogs(t *testing.T) {
	b := proclogtest.Capture(t)
	released := false
	if !Run("the test task", func() {
		defer func() { released = true }()
		panic("boom")
	}) {
		t.Error("Run did not report the panic")
	}
	if !released {
		t.Error("the task's deferred release did not run")
	}
	recs := b.Records(t)
	if len(recs) != 1 {
		t.Fatalf("%d records, want 1: %q", len(recs), b.String())
	}
	r := recs[0]
	stack, _ := r["stack"].(string)
	if r["msg"] != "panic in the test task, recovered: boom" || r["level"] != "ERROR" || r["task"] != "the test task" ||
		!strings.Contains(stack, "goroutine ") || !strings.Contains(stack, "safego_test.go") {
		t.Errorf("record = %v, want the task, the panic and the stack", r)
	}
	if Run("quiet", func() {}) || strings.Contains(b.String(), "quiet") {
		t.Error("work that returned was reported or logged")
	}
}

// The server platform's alert matches the panic line as the journal holds
// it, the whole JSON line, and matches no other line.
func TestPanicLineMatchesTheAlert(t *testing.T) {
	b := proclogtest.Capture(t)
	Run("group feed rdh-advisers", func() { panic("boom") })
	line := strings.TrimSuffix(b.String(), "\n")
	if strings.Contains(line, "\n") || !alertPattern.MatchString(line) {
		t.Errorf("the alert pattern does not match the single line %q", line)
	}
	b.Reset()
	Run("quiet", func() {})
	if alertPattern.MatchString(b.String()) {
		t.Errorf("the alert matched %q", b.String())
	}
}

// Go runs the work on its own goroutine, and the process survives its
// panic (were it not recovered, the test binary would exit).
func TestGoSurvivesAPanic(t *testing.T) {
	b := proclogtest.Capture(t)
	done := make(chan struct{})
	Go("the background task", func() {
		defer close(done)
		panic("boom")
	})
	<-done
	// The line is written just after the deferred close.
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(b.String(), "panic in the background task, recovered: boom"); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("log = %q, want the panic", b.String())
		}
	}
}

// A panic's value may carry a request's value, so it cannot write a log
// line of its own or make the line read in another order (ASVS V16.4.1);
// the stack keeps its lines, escaped within the one line.
func TestRunPanicValueCannotForgeALine(t *testing.T) {
	b := proclogtest.Capture(t)
	Run("the test task", func() { panic("boom\nFORGED line\u2028\u202e") })
	got := b.String()
	if strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
		t.Fatalf("log = %q, want one line", got)
	}
	if r := b.Records(t)[0]; r["msg"] != "panic in the test task, recovered: boom FORGED line  " {
		t.Errorf("msg = %q, want the panic value cleaned", r["msg"])
	}
	if !alertPattern.MatchString(got) {
		t.Errorf("the alert pattern does not match %q", got)
	}
}
