package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// A completed login records a login/ok event, and a wrong code records a
// verify/wrong_code attempt — the "attempted and successful logins" trail.
func TestLoginEventsRecorded(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"user@example.com"}})
	// A wrong attempt first, then the correct code (ConsumeMismatch does not
	// consume, so the real code is still valid).
	c.postForm("/verify-code", url.Values{"code": {"000000"}})
	c.postForm("/verify-code", url.Values{"code": {sender.code()}})

	events, err := listAuthEvents(context.Background(), srv.store, "user@example.com", 100)
	if err != nil {
		t.Fatal(err)
	}
	var sawWrong, sawLogin bool
	for _, e := range events {
		if e.EventType == store.AuthEventVerify && e.Outcome == store.AuthOutcomeWrongCode {
			sawWrong = true
		}
		if e.EventType == store.AuthEventLogin && e.Outcome == store.AuthOutcomeOK {
			sawLogin = true
		}
	}
	if !sawWrong {
		t.Error("wrong-code attempt was not recorded")
	}
	if !sawLogin {
		t.Error("successful login was not recorded")
	}
	if rows := srv.foldSignIns(events); len(rows) == 0 || rows[0].Result != "Signed in" || rows[0].How != "Email code" {
		t.Errorf("access log rows = %+v, want the sign-in shown as by email code", rows)
	}
}

// /verify records app access, deduplicated within the hour: many hits to the same
// app collapse to a single row.
func TestAppAccessRecordedAndDeduped(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, sender := testServer(t)
	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"user@example.com"}})
	c.postForm("/verify-code", url.Values{"code": {sender.code()}})

	for i := 0; i < 3; i++ {
		rec := c.get("/verify", anyGuard(t, srv))
		if rec.Code != http.StatusOK {
			t.Fatalf("/verify #%d = %d, want 200", i, rec.Code)
		}
	}
	rows, err := listAppAccess(context.Background(), srv.store, "user@example.com", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("app_access rows = %d, want 1 (hourly dedup)", len(rows))
	}
	if rows[0].Host != "any.example.com" {
		t.Errorf("host = %q, want any.example.com", rows[0].Host)
	}
}

// The dedup is per-hour: a second access in a later hour bucket adds a new row.
// Retention 0 disables the background prune so the test is deterministic.
func TestAccessAuditHourlyBucket(t *testing.T) {
	srv, _ := testServer(t)
	a := newAccessAudit(srv.store, 0)
	ctx := context.Background()
	t0 := time.Date(2026, 6, 29, 10, 5, 0, 0, time.UTC)

	a.record(ctx, "user@example.com", "app.example.com", "", t0)
	a.record(ctx, "user@example.com", "app.example.com", "", t0.Add(40*time.Minute)) // same hour
	// The same site written differently is the same site.
	a.record(ctx, "user@example.com", "App.Example.com:443", "", t0.Add(41*time.Minute))
	a.record(ctx, "user@example.com", "app.example.com.", "", t0.Add(42*time.Minute))
	if rows, _ := listAppAccess(ctx, srv.store, "user@example.com", 100); len(rows) != 1 {
		t.Fatalf("same-hour rows = %d, want 1", len(rows))
	}

	a.record(ctx, "user@example.com", "app.example.com", "", t0.Add(90*time.Minute)) // next hour
	if rows, _ := listAppAccess(ctx, srv.store, "user@example.com", 100); len(rows) != 2 {
		t.Fatalf("next-hour rows = %d, want 2", len(rows))
	}

	// A host that is not a hostname is not recorded, so nobody can invent
	// sites in the log through the Host header.
	for _, bad := range []string{"planka,fake.example.com", "a b.example.com", "x<y>.example.com"} {
		a.record(ctx, "user@example.com", bad, "", t0.Add(2*time.Hour))
	}
	if rows, _ := listAppAccess(ctx, srv.store, "user@example.com", 100); len(rows) != 2 {
		t.Fatalf("after malformed hosts rows = %d, want 2 (ignored)", len(rows))
	}

	// A blank host (a /verify with no X-Forwarded-Host) is ignored.
	a.record(ctx, "user@example.com", "", "", t0.Add(2*time.Hour))
	if rows, _ := listAppAccess(ctx, srv.store, "user@example.com", 100); len(rows) != 2 {
		t.Fatalf("after blank-host record rows = %d, want 2 (ignored)", len(rows))
	}
}

// PruneAuditBefore drops rows older than the retention cutoff from both audit
// tables while keeping recent ones.
func TestPruneAuditBefore(t *testing.T) {
	srv, _ := testServer(t)
	ctx := context.Background()
	old := time.Now().Add(-2 * 365 * 24 * time.Hour)
	recent := time.Now()

	for _, ts := range []time.Time{old, recent} {
		if err := srv.store.RecordAuthEvent(ctx, store.AuthEvent{
			Email: "a@example.com", EventType: store.AuthEventLogin, Outcome: store.AuthOutcomeOK, CreatedAt: ts,
		}); err != nil {
			t.Fatal(err)
		}
		if err := srv.store.RecordAppAccess(ctx, store.AppAccess{
			Email: "a@example.com", Host: "app.example.com", Bucket: ts.Unix() / 3600, CreatedAt: ts,
		}); err != nil {
			t.Fatal(err)
		}
	}

	if err := srv.store.PruneAuditBefore(ctx, time.Now().Add(-365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ev, _ := listAuthEvents(ctx, srv.store, "", 100); len(ev) != 1 {
		t.Fatalf("auth_events after prune = %d, want 1", len(ev))
	}
	if ac, _ := listAppAccess(ctx, srv.store, "", 100); len(ac) != 1 {
		t.Fatalf("app_access after prune = %d, want 1", len(ac))
	}
}

// recordFailsOnce is a store whose first app-access write fails.
type recordFailsOnce struct {
	store.Store
	calls int
}

func (f *recordFailsOnce) RecordAppAccess(ctx context.Context, a store.AppAccess) error {
	f.calls++
	if f.calls == 1 {
		return errors.New("disk full")
	}
	return f.Store.RecordAppAccess(ctx, a)
}

// A failed audit write must not suppress the rest of the hour: the next
// sighting of the same principal on the same app writes again.
func TestAccessAuditRetriesAfterFailedWrite(t *testing.T) {
	srv, _ := testServer(t)
	st := &recordFailsOnce{Store: srv.store}
	a := newAccessAudit(st, 0)
	now := time.Unix(1_700_000_000, 0)
	a.record(context.Background(), "user@example.com", "app.example.com", "", now)
	a.record(context.Background(), "user@example.com", "app.example.com", "", now.Add(time.Minute))
	if st.calls != 2 {
		t.Fatalf("store calls = %d, want 2 (retry after the failed write)", st.calls)
	}
	// Once written, the hour is deduplicated again.
	a.record(context.Background(), "user@example.com", "app.example.com", "", now.Add(2*time.Minute))
	if st.calls != 2 {
		t.Errorf("store calls = %d after a successful write, want still 2", st.calls)
	}
}
