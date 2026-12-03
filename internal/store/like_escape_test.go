package store

import (
	"context"
	"testing"
	"time"
)

// likeContains escapes LIKE's pattern characters, so that a search for "_"
// or "%" matches those characters and nothing else.
func TestLikeContainsEscapes(t *testing.T) {
	for in, want := range map[string]string{
		"amy":    "%amy%",
		"A_B":    `%a\_b%`,
		"100%":   `%100\%%`,
		`a\b`:    `%a\\b%`,
		`%_\`:    `%\%\_\\%`,
		"":       "%%",
		"x%y_z.": `%x\%y\_z.%`,
	} {
		if got := likeContains(in); got != want {
			t.Errorf("likeContains(%q) = %q, want %q", in, got, want)
		}
	}
}

// FindGroupMembers matches "_" and "%" literally: an underscore does not
// stand for any one character, nor a percent sign for anything at all.
func TestFindGroupMembersEscapesLike(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.CreateGroup(ctx, "team", "Team"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGroupMembers(ctx, "team", []string{"a_b@example.org", "axb@example.org", "pct%x@example.org", `back\slash@example.org`}); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string][]string{
		"a_b":  {"a_b@example.org"},
		"_":    {"a_b@example.org"},
		"%":    {"pct%x@example.org"},
		"t%x":  {"pct%x@example.org"},
		`\`:    {`back\slash@example.org`},
		"a%b":  nil,
		"zz_z": nil,
	} {
		ms, err := s.FindGroupMembers(ctx, q, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, m := range ms {
			got = append(got, m.Email)
		}
		if len(got) != len(want) || (len(want) > 0 && got[0] != want[0]) {
			t.Errorf("FindGroupMembers(%q) = %v, want %v", q, got, want)
		}
	}
}

// The access log's part-address filter, which uses likeContains, matches
// "_" and "%" literally too.
func TestAccessFilterEscapesLike(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Now()
	for _, e := range []string{"a_b@example.org", "axb@example.org", "pct%x@example.org"} {
		if err := s.RecordAppAccess(ctx, AppAccess{Email: e, Host: "app.example.org", Bucket: now.Unix() / 3600, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	for q, want := range map[string]int{"a_b": 1, "_": 1, "%": 1, "a%b": 0} {
		sums, err := s.SummariseAppAccess(ctx, AccessFilter{Email: q, Since: now.Add(-time.Hour)}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(sums) != want {
			t.Errorf("the filter %q matched %d rows, want %d: %+v", q, len(sums), want, sums)
		}
	}
}
