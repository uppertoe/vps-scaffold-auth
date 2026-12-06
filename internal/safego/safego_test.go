package safego

import (
	"bytes"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

// captureLog sends the standard logger to a buffer for the test.
func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	b := &syncBuffer{}
	out, flags := log.Writer(), log.Flags()
	log.SetOutput(b)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(out); log.SetFlags(flags) })
	return b
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A panic in background work is recovered and logged with what was
// running, the panic and the stack; the work's own deferred calls run
// first, so it releases what it holds. Work that returns is not logged.
func TestRunRecoversAndLogs(t *testing.T) {
	b := captureLog(t)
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
	got := b.String()
	if !strings.HasPrefix(got, "panic in the test task, recovered: boom\n") || !strings.Contains(got, "goroutine ") || !strings.Contains(got, "safego_test.go") {
		t.Errorf("log = %q, want the task, the panic and the stack", got)
	}
	if Run("quiet", func() {}) || strings.Contains(b.String(), "quiet") {
		t.Error("work that returned was reported or logged")
	}
}

// Go runs the work on its own goroutine, and the process survives its
// panic (were it not recovered, the test binary would exit).
func TestGoSurvivesAPanic(t *testing.T) {
	b := captureLog(t)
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
// line of its own (ASVS V16.4.1); the stack keeps its lines.
func TestRunPanicValueCannotForgeALine(t *testing.T) {
	b := captureLog(t)
	Run("the test task", func() { panic("boom\nFORGED line\u2028\u202e") })
	got := b.String()
	if !strings.HasPrefix(got, "panic in the test task, recovered: boom FORGED line  \n") || strings.Contains(got, "\nFORGED") {
		t.Errorf("log = %q, want the panic value on the first line", got)
	}
}
