package authz

import "testing"

// CanonicalGroupName folds only the ASCII capitals, as SQLite's NOCASE does,
// so the store and Go agree on which names are one name.
func TestCanonicalGroupName(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"senior", "senior"},
		{" Senior ", "senior"},
		{"SENIOR-Team_2", "senior-team_2"},
		{"Kelvin", "Kelvin"}, // the Kelvin sign is not "k"
		{"ſenior", "ſenior"}, // nor is the long s "s"
		{"Équipe", "Équipe"}, // nor É "é"
		{"", ""},
	} {
		if got := CanonicalGroupName(c.in); got != c.want {
			t.Errorf("CanonicalGroupName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Every valid name is canonical already.
	for _, n := range []string{"senior", "a-b_c", "x1"} {
		if !ValidGroupName(n) || CanonicalGroupName(n) != n {
			t.Errorf("%q is valid but not canonical", n)
		}
	}
}
