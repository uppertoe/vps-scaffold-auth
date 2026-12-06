package store

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The sealed values read for the re-seals and the start-up check are those
// in live rows: an expired pending secret and a withdrawn card's code are
// left out, whether the card was withdrawn by this release (which clears
// the code) or an earlier one (which kept it). Withdrawing a card clears
// its sealed code and keeps its hash.
func TestSealedValuesSkipRowsNeverOpenedAgain(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.SetTOTPSecret(ctx, "a@example.com", "v1:totp"))
	must(s.SaveTOTPPending(ctx, TOTPPending{SessionID: 1, Email: "a@example.com", Secret: "v1:live-pending", Source: "own", ExpiresAt: now.Add(time.Hour)}, now))
	must(s.SaveTOTPPending(ctx, TOTPPending{SessionID: 2, Email: "b@example.com", Secret: "v1:expired-pending", Source: "own", ExpiresAt: now.Add(-time.Minute)}, now))
	_, err := s.CreateBreakGlassCode(ctx, BreakGlassCode{Label: "Live", App: "lab", Role: "user", TokenEnc: "v1:live-card", TokenHash: "h1"})
	must(err)
	withdrawn, err := s.CreateBreakGlassCode(ctx, BreakGlassCode{Label: "Withdrawn", App: "lab", Role: "user", TokenEnc: "v1:withdrawn-card", TokenHash: "h2"})
	must(err)
	must(s.RevokeBreakGlassCode(ctx, withdrawn))
	older, err := s.CreateBreakGlassCode(ctx, BreakGlassCode{Label: "Withdrawn earlier", App: "lab", Role: "user", TokenEnc: "v1:withdrawn-earlier", TokenHash: "h3"})
	must(err)
	// As a release before this one withdrew a card: the code stays.
	_, err = s.db.ExecContext(ctx, `UPDATE break_glass_codes SET status = ? WHERE id = ?`, BreakGlassRevoked, older)
	must(err)

	c, _, err := s.GetBreakGlassCode(ctx, withdrawn)
	must(err)
	if c.TokenEnc != "" || c.TokenHash != "h2" || c.Status != BreakGlassRevoked {
		t.Errorf("a withdrawn card = %q %q %q, want its code cleared and its hash kept", c.TokenEnc, c.TokenHash, c.Status)
	}

	values, err := s.SealedValues(ctx, now)
	must(err)
	var got []string
	for _, v := range values {
		got = append(got, v.Column+"="+v.Value)
	}
	sort.Strings(got)
	want := "break_glass_codes.token_enc=v1:live-card totp_pending.secret=v1:live-pending totp_secrets.secret=v1:totp"
	if strings.Join(got, " ") != want {
		t.Errorf("sealed values = %q, want %q", got, want)
	}
	seen := 0
	must(s.RotateSealed(ctx, now, func(column, value string) (string, bool, error) {
		seen++
		return value, false, nil
	}))
	if seen != 3 {
		t.Errorf("the re-seal passed %d values, want the 3 live ones", seen)
	}
}

// The read-only open never writes, including when the database has a
// write-ahead log beside it, as a running gateway's has.
func TestOpenReadOnlyRefusesWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.db")
	live, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if err := live.SetTOTPSecret(context.Background(), "a@example.com", "v1:x"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + "-wal"); err != nil {
		t.Fatalf("no write-ahead log beside a live database: %v", err)
	}
	db, err := openReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM totp_secrets`); err == nil {
		t.Fatal("the read-only open wrote to the database")
	}
	values, _, err := ReadSealedFile(path, time.Now())
	if err != nil || len(values) != 1 {
		t.Errorf("ReadSealedFile beside a live gateway = %v, %v", values, err)
	}
}
