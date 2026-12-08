package policy

import (
	"reflect"
	"slices"
	"testing"
)

// A session's groups are folded to the canonical form before they are
// compared: a session saved before the store returned canonical names may
// name a list "Senior", and the role data names it "senior".
func TestListsAreCanonical(t *testing.T) {
	got := Lists("guest, Senior ,TEAM,Admin,Kelvin")
	want := map[string]bool{"senior": true, "team": true, "Kelvin": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Lists = %v, want %v", got, want)
	}
}

// A staff-only list is taken from an outsider's groups whatever its case in
// the session, and a name that only a Unicode fold would equate with a
// staff-only list is left alone (it is a different list).
func TestWithoutStaffOnlyFoldsTheSessionsCase(t *testing.T) {
	so := map[string]bool{"senior": true, "kelvin": true}
	if got := withoutStaffOnly("guest,Senior,team,SENIOR", so); got != "guest,team" {
		t.Errorf("withoutStaffOnly = %q, want guest,team", got)
	}
	if got := withoutStaffOnly("guest,Kelvin", so); got != "guest,Kelvin" {
		t.Errorf("withoutStaffOnly folded the Kelvin sign: %q", got)
	}
}

// The minimised case from the differential test: a guest on the staff-only
// list "Senior", which holds editor of lab, is refused at a lab/editor guard;
// a member is refused too; staff on the same list, in either case, are
// admitted as editor.
func TestMixedCaseStaffOnlyList(t *testing.T) {
	m := testManifestParsed(t)
	guard := Guard{Named: true, App: "lab", Role: "editor", Host: "lab.example.com"}
	for _, tc := range []struct {
		name   string
		reader Reader
		allow  bool
	}{
		{"guest", Reader{Kind: Guest, Email: "gil@outside.example", Groups: "guest,Senior", Addr: outsideAddr}, false},
		{"member", Reader{Kind: Member, Email: "mo@outside.example", Groups: "user,Senior", Addr: outsideAddr}, false},
		{"staff", Reader{Kind: Staff, Email: "sam@staff.example", Groups: "user,Senior", Addr: outsideAddr}, true},
	} {
		d := Decide(Input{Now: testNow, Guard: guard, Reader: tc.reader, Manifest: m, Grants: grantsFor(gStaffOnlyList, tc.reader.Email)})
		if allowed := d.Outcome == Allow && slices.Equal(d.Roles, []string{"editor"}); allowed != tc.allow {
			t.Errorf("%s on Senior: %v %v, want allowed=%v", tc.name, d.Outcome, d.Roles, tc.allow)
		}
	}
}
