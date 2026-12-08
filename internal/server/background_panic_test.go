package server

import (
	"context"
	"github.com/uppertoe/vps-scaffold-auth/internal/ntfy"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// logsTo sends the process log to a buffer for the test.
func logsTo(t *testing.T) *proclogtest.Buffer {
	t.Helper()
	return proclogtest.Capture(t)
}

// A mail sender that panics is logged with its stack, the gateway carries
// on, and its slot is given back: after more panics than there are slots,
// a code and a notice are still sent (ASVS V16.5.4).
func TestPanickingMailSenderReturnsItsSlot(t *testing.T) {
	srv, _ := testServer(t)
	logs := logsTo(t)
	boom := func(context.Context) error { panic("test: the sender panicked") }
	for _, via := range []struct {
		name  string
		slots chan struct{}
		send  func(string, func(context.Context) error)
	}{{"code", srv.mailSlots, srv.sendMail}, {"notice", srv.noticeSlots, srv.sendNotice}} {
		for range 2 * cap(via.slots) {
			via.send("test "+via.name, boom)
			waitFor(t, func() bool { return len(via.slots) == 0 })
		}
		waitFor(t, func() bool {
			return strings.Count(logs.String(), "panic in send test "+via.name+", recovered") == 2*cap(via.slots)
		})
		sent := make(chan struct{})
		via.send("test "+via.name, func(context.Context) error { close(sent); return nil })
		select {
		case <-sent:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no mail sent after the panics; a slot leaked", via.name)
		}
	}
	if strings.Contains(logs.String(), "not sent") {
		t.Error("a send was refused for want of a slot")
	}
	if !strings.Contains(logs.String(), "goroutine ") {
		t.Error("the log lacks the stack")
	}
}

// pruneStore panics when the audit is pruned, and counts the attempts.
type pruneStore struct {
	store.Store
	prunes atomic.Int32
}

func (p *pruneStore) PruneAuditBefore(context.Context, time.Time) error {
	p.prunes.Add(1)
	panic("test: the prune panicked")
}

// The audit sweep that panics is logged, and the next hour's sweep still
// runs: the flag that allows one sweep at a time is cleared.
func TestPanickingAuditSweepRunsAgain(t *testing.T) {
	srv, _ := testServer(t)
	logs := logsTo(t)
	st := &pruneStore{Store: srv.store}
	a := newAccessAudit(st, time.Hour)
	pruning := func() bool {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.pruning
	}
	now := time.Now()
	for i := range 2 {
		a.record(context.Background(), "user@example.com", "app.example.com", "person", now.Add(time.Duration(i)*time.Hour))
		waitFor(t, func() bool { return st.prunes.Load() == int32(i+1) && !pruning() })
	}
	waitFor(t, func() bool {
		return strings.Count(logs.String(), "panic in prune audit log, recovered: test: the prune panicked") == 2
	})
}

// panicStore panics when a feed's sync state is read, once armed.
type panicStore struct {
	store.Store
	armed atomic.Bool
}

func (p *panicStore) ListGroupSyncStates(ctx context.Context) (map[string]store.GroupSyncState, error) {
	if p.armed.Load() {
		panic("test: the sync panicked")
	}
	return p.Store.ListGroupSyncStates(ctx)
}

// A feed retry that panics gives up its place, so the next round syncs
// the group again rather than skipping it as busy.
func TestPanickingFeedRetryEnds(t *testing.T) {
	srv, body, _, _ := retryServer(t, 30*time.Millisecond)
	logs := logsTo(t)
	ps := &panicStore{Store: srv.store}
	srv.store = ps
	body.Store("500")
	srv.scheduledSync(context.Background(), "rdh-advisers")
	if !retrying(srv) {
		t.Fatal("a 500 from the feed did not start a retry")
	}
	ps.armed.Store(true)
	waitFor(t, func() bool { return !retrying(srv) })
	// The line is logged just after the retry gives up its place.
	waitFor(t, func() bool {
		return strings.Contains(logs.String(), "panic in group feed rdh-advisers retry, recovered: test: the sync panicked")
	})
}

// assignmentsStore panics the first time the role assignments are read,
// and counts the reads.
type assignmentsStore struct {
	store.Store
	reads atomic.Int32
}

func (a *assignmentsStore) ListRoleAssignments(ctx context.Context, app string) ([]store.RoleAssignment, error) {
	if a.reads.Add(1) == 1 {
		panic("test: the reminders panicked")
	}
	return a.Store.ListRoleAssignments(ctx, app)
}

// A round of reminders that panics is logged, and the next round runs.
func TestPanickingReminderRoundRunsAgain(t *testing.T) {
	srv, _ := testServer(t)
	logs := logsTo(t)
	st := &assignmentsStore{Store: srv.store}
	srv.store = st
	first, every := reminderFirst, reminderEvery
	t.Cleanup(func() { reminderFirst, reminderEvery = first, every })
	reminderFirst, reminderEvery = 5*time.Millisecond, 5*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.StartReminders(ctx)
	waitFor(t, func() bool { return st.reads.Load() >= 2 })
	waitFor(t, func() bool {
		return strings.Contains(logs.String(), "panic in reminders, recovered: test: the reminders panicked")
	})
}

// A group whose scheduled sync panics is logged, and the next round syncs
// it again.
func TestPanickingFeedRoundRunsAgain(t *testing.T) {
	srv, _, _, _ := retryServer(t, time.Hour)
	logs := logsTo(t)
	ps := &panicStore{Store: srv.store}
	ps.armed.Store(true)
	srv.store = ps
	first := feedFirstDelay
	t.Cleanup(func() { feedFirstDelay = first })
	feedFirstDelay = 5 * time.Millisecond
	srv.cfg.FeedInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.StartFeeds(ctx)
	waitFor(t, func() bool {
		return strings.Count(logs.String(), "panic in group feed rdh-advisers, recovered: test: the sync panicked") >= 2
	})
}

// panicTransport panics on every request.
type panicTransport struct{}

func (panicTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("test: the alert panicked")
}

// A feed alert whose delivery panics is logged, and the gateway carries on.
func TestPanickingFeedAlertIsRecovered(t *testing.T) {
	srv, _, _, _ := retryServer(t, time.Hour)
	logs := logsTo(t)
	srv.ops = ntfy.New("https://ntfy.example.com/topic", "")
	srv.ops.SetTransport(panicTransport{}, 0)
	srv.postFeedAlert("test", "a panicking alert")
	waitFor(t, func() bool {
		return strings.Contains(logs.String(), "panic in operator alert, recovered: test: the alert panicked")
	})
}
