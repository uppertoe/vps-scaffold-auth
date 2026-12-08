package restoreguard

import (
	"context"
	"testing"
	"time"
)

// A ledger written before the workspace was renamed the team holds the old
// kinds in lines that are never rewritten. Each is replayed as the kind it
// became: a retirement and a creation insert the team retired, and an
// argument count that fits no kind is still refused.
func TestLegacyLedgerKindsAreReplayedAsTeamKinds(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.start()
	at := time.Now().Unix()
	rep := e.g.Replay(ctx, []Entry{
		{Kind: "workspace", Args: []string{"ledger", "old"}, At: at},
		{Kind: "workspace-created", Args: []string{"ledger", "made"}, At: at},
		{Kind: "workspace-member", Args: []string{"ledger", "old", "amy@example.com"}, At: at},
		{Kind: "workspace-role", Args: []string{"ledger", "old", "amy@example.com", "user"}, At: at},
	})
	if rep.Failed != 0 {
		t.Fatalf("replay: %+v", rep)
	}
	teams, err := e.st.ListTeams(ctx)
	if err != nil || len(teams) != 2 || teams[0].RetiredAt.IsZero() || teams[1].RetiredAt.IsZero() {
		t.Fatalf("teams after the replay: %+v (%v), want both retired", teams, err)
	}
	if rep := e.g.Replay(ctx, []Entry{{Kind: "workspace", Args: []string{"ledger"}, At: at}}); rep.Failed != 1 {
		t.Errorf("a legacy kind with the wrong arguments: %+v, want one failure", rep)
	}
}
