package store

import (
	"context"
	"testing"
	"time"
)

// A session's team is stored with it, read back, and kept by a renewal;
// a session stored without one reads back with none.
func TestSessionTeamRoundTrip(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	base := Session{Email: "amy@example.com", SignedIn: now, Renewed: now, TTL: time.Hour, Expires: now.Add(time.Hour), LastSeen: now}
	with, without := base, base
	with.Hash, with.Team = []byte("with"), "wk4q7z"
	without.Hash = []byte("without")
	idWith, err := s.CreateSession(ctx, with)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSession(ctx, without); err != nil {
		t.Fatal(err)
	}
	with.ID, with.Kind, with.Renewed = idWith, "member", now.Add(time.Minute)
	with.Team = "wchanged" // a renewal never changes the team
	if err := s.UpdateSession(ctx, with); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSessions(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range rows {
		got[string(x.Hash)] = x.Team
	}
	if got["with"] != "wk4q7z" || got["without"] != "" || len(got) != 2 {
		t.Errorf("teams read back = %v", got)
	}
}
