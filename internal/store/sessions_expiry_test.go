package store

import (
	"context"
	"testing"
	"time"
)

func sessionAt(hash string, expires time.Time) Session {
	return Session{Hash: []byte(hash), Email: "amy@example.com", SignedIn: expires.Add(-time.Hour), Renewed: expires.Add(-time.Hour),
		TTL: time.Hour, Expires: expires, LastSeen: expires.Add(-time.Hour)}
}

// A session is live until the second it expires: at that second it is no
// longer listed, and a record of a converted cookie is the same. The listing
// is what the gateway loads sessions from, so a boundary that includes the
// expiry second would give a session one second more than it was granted.
func TestSessionsAreNotListedAtTheirExpiry(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	exp := time.Unix(1_800_000_000, 0)
	if _, err := s.CreateSession(ctx, sessionAt("s", exp)); err != nil {
		t.Fatal(err)
	}
	// A conversion record is stored with the session it made, which lasts as long.
	if _, _, err := s.CreateMigratedSession(ctx, sessionAt("m", exp), exp); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		at   time.Time
		want int
	}{{exp.Add(-time.Second), 1}, {exp, 0}, {exp.Add(time.Second), 0}} {
		rows, err := s.ListSessions(ctx, c.at)
		if err != nil {
			t.Fatal(err)
		}
		mig, err := s.ListMigratedSessions(ctx, c.at)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2*c.want || len(mig) != c.want {
			t.Errorf("at expiry%+ds: %d sessions and %d conversion records listed, want %d and %d", c.at.Unix()-exp.Unix(), len(rows), len(mig), 2*c.want, c.want)
		}
	}
}

// The standard build refuses a session that has a workspace, and deletes
// those it finds: the sessions with a workspace go, and the others stay.
func TestDeleteTenantSessionsKeepsTheOthers(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	with, without := sessionAt("with", now.Add(time.Hour)), sessionAt("without", now.Add(time.Hour))
	with.Tenant = "wk4q7z"
	for _, x := range []Session{with, without} {
		if _, err := s.CreateSession(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteTenantSessions(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSessions(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || string(rows[0].Hash) != "without" {
		t.Errorf("sessions left = %+v, want only the one without a workspace", rows)
	}
}

// A session ended twice keeps the later of the times, so a second record,
// made earlier or for a shorter life, cannot shorten the mark the browser is
// told; and the sweep of expired sessions removes a record only once the
// session it marks would have expired.
func TestEndedSessionRecordsKeepTheLaterTimesAndOutliveTheSweep(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	t0 := time.Unix(1_800_000_000, 0)
	rec := func(at, until time.Time) {
		t.Helper()
		if err := s.RecordEndedSessions(ctx, []EndedSession{{Hash: []byte("h"), At: at, Until: until}}); err != nil {
			t.Fatal(err)
		}
	}
	rec(t0.Add(time.Minute), t0.Add(2*time.Hour))
	rec(t0, t0.Add(time.Hour)) // earlier, and shorter
	got, err := s.ListEndedSessions(ctx, t0)
	if err != nil {
		t.Fatal(err)
	}
	x, ok := got["h"]
	if !ok {
		t.Fatal("the ended session was not listed")
	}
	if !x.At.Equal(t0.Add(time.Minute)) || !x.Until.Equal(t0.Add(2*time.Hour)) {
		t.Errorf("record = ended %v until %v, want the later of each (%v, %v)", x.At, x.Until, t0.Add(time.Minute), t0.Add(2*time.Hour))
	}
	// A sweep that runs while the session would still be live keeps the record.
	if err := s.DeleteExpiredSessions(ctx, t0.Add(90*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListEndedSessions(ctx, t0.Add(90*time.Minute)); len(got) != 1 {
		t.Errorf("the sweep removed a record whose session had not yet expired: %v", got)
	}
	// And one that runs after it would have expired removes it.
	if err := s.DeleteExpiredSessions(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ListEndedSessions(ctx, t0); len(got) != 0 {
		t.Errorf("the record of an expired session was kept: %v", got)
	}
}
