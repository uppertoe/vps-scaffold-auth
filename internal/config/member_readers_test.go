//go:build !demo

package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const readerToken = "0123456789abcdef0123456789abcdef-a"

func TestMemberReadersOffByDefault(t *testing.T) {
	setValid(t)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.MemberReaders) != 0 || c.MembersListenAddr != "" {
		t.Fatalf("readers = %+v on %q", c.MemberReaders, c.MembersListenAddr)
	}
	// The alias is still set, so a gateway on a members network refuses
	// public connections there.
	if c.MembersAlias != "auth-members" || c.MembersReadersSet {
		t.Fatalf("alias %q, readers set %v", c.MembersAlias, c.MembersReadersSet)
	}
}

// writeReadersFile writes a member-readers manifest and points
// MEMBER_READERS_FILE at it.
func writeReadersFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "member-readers.tsv")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MEMBER_READERS_FILE", path)
	return path
}

// captureLogs collects what the member-readers code logs.
func captureLogs(t *testing.T) *[]string {
	t.Helper()
	var lines []string
	old := logPrintf
	logPrintf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	t.Cleanup(func() { logPrintf = old })
	return &lines
}

func readerGroups(c *Config) map[string]string {
	out := map[string]string{}
	for _, r := range c.MemberReaders {
		out[r.App] = strings.Join(r.Groups, " ")
	}
	return out
}

func TestMemberReadersFile(t *testing.T) {
	setValid(t)
	logs := captureLogs(t)
	t.Setenv("MEMBER_READER_TOKEN_TEACHING_CASES", readerToken)
	t.Setenv("MEMBER_READER_TOKEN_DIGEST", readerToken+"-digest")
	writeReadersFile(t, strings.Join([]string{
		"# rendered from the apps' scaffold-members markers",
		"",
		"   ",
		"teaching-cases\tteaching_cases_coordinators",
		"Teaching-Cases\tRDH-Advisers\r",
		"teaching-cases\tteaching_cases_coordinators", // a duplicate row
		"digest\treviewers",
		"digest\tadmin",            // a base role: skipped
		"digest\tguest",            // a base role: skipped
		"digest\tUser",             // a base role in capitals: skipped
		"digest reviewers",         // no tab: skipped
		"digest\treviewers\textra", // three fields: skipped
		"bad app!\treviewers",      // a bad app name: skipped
		"digest\tBad Group",        // a bad group name: skipped
		"",
	}, "\n"))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	got := readerGroups(c)
	if len(got) != 2 || got["teaching-cases"] != "teaching_cases_coordinators rdh-advisers" || got["digest"] != "reviewers" {
		t.Fatalf("readers = %v", got)
	}
	if c.MembersListenAddr != DefaultMembersListenAddr || len(c.UnusableMemberReaders) != 0 {
		t.Fatalf("listen %q, unusable %+v", c.MembersListenAddr, c.UnusableMemberReaders)
	}
	if n := len(*logs); n != 7 {
		t.Errorf("logged %d lines, want one per skipped row: %q", n, *logs)
	}
	for _, l := range *logs {
		if !strings.HasPrefix(l, "ERROR member readers:") || !strings.Contains(l, "skipped") {
			t.Errorf("log line %q", l)
		}
	}
}

// A token must have more than eight distinct characters and must not be any
// of the gateway's other secrets. A token that fails leaves its app without
// access, and never stops the gateway.
func TestMemberReadersWeakTokens(t *testing.T) {
	setValid(t)
	logs := captureLogs(t)
	t.Setenv("RESEND_API_KEY", "re_0123456789abcdefghijklmnopqrstuvwxyz")
	t.Setenv("MEMBER_READER_TOKEN_REPEAT", strings.Repeat("a", 40))             // too simple
	t.Setenv("MEMBER_READER_TOKEN_EIGHT", strings.Repeat("abcdefgh", 5))        // eight symbols
	t.Setenv("MEMBER_READER_TOKEN_SESSION", "0123456789abcdef0123456789abcdef") // SESSION_SECRET
	t.Setenv("MEMBER_READER_TOKEN_RESEND", "re_0123456789abcdefghijklmnopqrstuvwxyz")
	t.Setenv("MEMBER_READER_TOKEN_NINE", strings.Repeat("abcdefghi", 4)) // nine symbols: enough
	t.Setenv("AUTH_SIGNING_KEY", strings.Repeat("fedcba9876543210", 4))
	t.Setenv("MEMBER_READER_TOKEN_SIGNING", strings.Repeat("fedcba9876543210", 4)) // AUTH_SIGNING_KEY
	writeReadersFile(t, "repeat\tstaff\nsession\tstaff\neight\tstaff\nresend\tstaff\nsigning\tstaff\nnine\tstaff\n")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := readerGroups(c); len(got) != 1 || got["nine"] != "staff" {
		t.Fatalf("readers = %v", got)
	}
	want := map[string]string{
		"repeat":  ProblemSimpleToken,
		"eight":   ProblemSimpleToken,
		"session": ProblemSecretToken,
		"resend":  ProblemSecretToken,
		"signing": ProblemSecretToken,
	}
	if len(c.UnusableMemberReaders) != len(want) {
		t.Fatalf("unusable = %+v", c.UnusableMemberReaders)
	}
	for _, u := range c.UnusableMemberReaders {
		if want[u.App] != u.Problem {
			t.Errorf("%s: problem %q, want %q", u.App, u.Problem, want[u.App])
		}
	}
	if len(*logs) != len(want) {
		t.Errorf("logs = %q", *logs)
	}
	for _, l := range *logs {
		if strings.Contains(l, "0123456789abcdef") || strings.Contains(l, "re_0123") || strings.Contains(l, "fedcba98") {
			t.Errorf("a secret reached the log: %q", l)
		}
	}
}

// The file accepts exactly the gateway's own group names:
// lower case after lower-casing, letters, digits, "-" and "_", no dots.
func TestMemberReadersGroupGrammar(t *testing.T) {
	setValid(t)
	captureLogs(t)
	t.Setenv("MEMBER_READER_TOKEN_DIGEST", readerToken)
	writeReadersFile(t, "digest\t_leads\ndigest\tnight-shift.v2\ndigest\tRDH-Relievers\n")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := readerGroups(c); got["digest"] != "_leads rdh-relievers" {
		t.Fatalf("readers = %v", got)
	}
}

// The members endpoint listens on DefaultMembersListenAddr whenever the
// file is set, even with no usable reader. A LISTEN_ADDR on the same port is
// logged, not fatal, and the gateway runs without the members listener; the
// alias is refused on the public listener either way.
func TestMembersListenFromTheFile(t *testing.T) {
	for name, tc := range map[string]struct {
		listenAddr, listen string
	}{
		"default":            {":8080", DefaultMembersListenAddr},
		"the members port":   {":8081", ""},
		"the port by number": {"0.0.0.0:08081", ""},
	} {
		t.Run(name, func(t *testing.T) {
			setValid(t)
			logs := captureLogs(t)
			t.Setenv("LISTEN_ADDR", tc.listenAddr)
			writeReadersFile(t, "# no apps yet\n")
			c, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if c.MembersListenAddr != tc.listen || c.MembersAlias != "auth-members" || !c.MembersReadersSet {
				t.Fatalf("listen %q alias %q readers set %v", c.MembersListenAddr, c.MembersAlias, c.MembersReadersSet)
			}
			if (tc.listen == "") != (len(*logs) == 1) {
				t.Errorf("logs = %q", *logs)
			}
		})
	}
}

// MEMBER_READERS and MEMBERS_LISTEN_ADDR are retired: a gateway that still
// sets them starts, with no reader and the usual alias, and names them for
// the start-up warning.
func TestRetiredMemberSettingsAreIgnored(t *testing.T) {
	setValid(t)
	captureLogs(t)
	t.Setenv("MEMBER_READER_TOKEN_DIGEST", readerToken)
	t.Setenv("MEMBER_READERS", "digest=coordinators")
	t.Setenv("MEMBERS_LISTEN_ADDR", "members:9000")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.MemberReaders) != 0 || c.MembersListenAddr != "" || c.MembersAlias != "auth-members" || c.MembersReadersSet {
		t.Fatalf("readers %+v on %q, alias %q", c.MemberReaders, c.MembersListenAddr, c.MembersAlias)
	}
	if strings.Join(c.RetiredSet, " ") != "MEMBER_READERS MEMBERS_LISTEN_ADDR" {
		t.Errorf("RetiredSet = %v", c.RetiredSet)
	}
}

// A problem with the file never stops the gateway: a missing file is logged
// and leaves no reader, the endpoint still listens, and the alias is still
// refused on the public listener.
func TestMemberReadersFileMissing(t *testing.T) {
	setValid(t)
	logs := captureLogs(t)
	t.Setenv("MEMBER_READER_TOKEN_DIGEST", readerToken)
	t.Setenv("MEMBER_READERS_FILE", filepath.Join(t.TempDir(), "absent.tsv"))
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.MemberReaders) != 0 || c.MembersListenAddr != DefaultMembersListenAddr || c.MembersAlias != "auth-members" {
		t.Fatalf("readers = %+v on %q, alias %q", c.MemberReaders, c.MembersListenAddr, c.MembersAlias)
	}
	// An unreadable file must never clear approvals.
	if c.MemberReadersFileRead {
		t.Fatal("an unreadable file counts as read")
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "ERROR member readers") || !strings.Contains((*logs)[0], "absent.tsv") {
		t.Errorf("logs = %q", *logs)
	}
}

// An app the file lists without a usable token is left without access and
// logged once, naming the variable it needs; the gateway still starts, the
// other apps keep their access, and the listener runs so that its reads are
// refused as an unknown token.
func TestMemberReadersFileAppWithoutToken(t *testing.T) {
	setValid(t)
	logs := captureLogs(t)
	t.Setenv("MEMBER_READER_TOKEN_DIGEST", readerToken)
	t.Setenv("MEMBER_READER_TOKEN_SHORT_ONE", "short-token-0123456789")
	t.Setenv("MEMBER_READER_TOKEN_TWIN_A", readerToken+"-twin") // two apps share
	t.Setenv("MEMBER_READER_TOKEN_TWIN_B", readerToken+"-twin") // this token
	writeReadersFile(t, "digest\tcoordinators\nteaching-cases\tcoordinators\nteaching-cases\tleads\nshort-one\treviewers\ntwin-a\tleads\ntwin-b\tleads\n")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if got := readerGroups(c); len(got) != 1 || got["digest"] != "coordinators" {
		t.Fatalf("readers = %v", got)
	}
	if c.MembersListenAddr != DefaultMembersListenAddr {
		t.Fatalf("listen %q", c.MembersListenAddr)
	}
	// The file was read, and every app it lists counts for its approvals,
	// usable or not.
	if !c.MemberReadersFileRead || strings.Join(c.MemberReadersFilePairs["teaching-cases"], " ") != "coordinators leads" {
		t.Fatalf("file read %v, pairs %v", c.MemberReadersFileRead, c.MemberReadersFilePairs)
	}
	want := map[string]string{
		"short-one":      "MEMBER_READER_TOKEN_SHORT_ONE",
		"teaching-cases": "MEMBER_READER_TOKEN_TEACHING_CASES",
		"twin-a":         "MEMBER_READER_TOKEN_TWIN_A",
		"twin-b":         "MEMBER_READER_TOKEN_TWIN_B",
	}
	if len(c.UnusableMemberReaders) != len(want) {
		t.Fatalf("unusable = %+v", c.UnusableMemberReaders)
	}
	for _, u := range c.UnusableMemberReaders {
		if want[u.App] != u.TokenEnv || u.Problem == "" {
			t.Errorf("unusable %+v", u)
		}
		if u.App == "teaching-cases" && strings.Join(u.Groups, " ") != "coordinators leads" {
			t.Errorf("teaching-cases groups = %v", u.Groups)
		}
	}
	if len(*logs) != len(want) {
		t.Fatalf("logs = %q", *logs)
	}
	for _, l := range *logs {
		if !strings.HasPrefix(l, "ERROR member readers:") || !strings.Contains(l, "MEMBER_READER_TOKEN_") {
			t.Errorf("log line %q", l)
		}
	}

	// Only an app without a token: the endpoint still runs, and answers it
	// as an unknown token.
	setValid(t)
	writeReadersFile(t, "teaching-cases\tcoordinators\n")
	c, err = Load()
	if err != nil || len(c.MemberReaders) != 0 || len(c.UnusableMemberReaders) != 1 || c.MembersListenAddr != DefaultMembersListenAddr {
		t.Fatalf("readers = %+v, unusable %+v on %q, %v", c.MemberReaders, c.UnusableMemberReaders, c.MembersListenAddr, err)
	}
}

// During a rotation an app may have a next token beside its current one.
// A next token passes the same checks as a current one: one that is too
// short or simple, equal to another of the gateway's secrets, equal to the
// app's current token, or shared with another app is logged, without the
// token, and ignored, and the app keeps its current token. A current token
// that another app has as its next token is shared, and refused as such.
func TestMemberReaderNextTokens(t *testing.T) {
	setValid(t)
	logs := captureLogs(t)
	const (
		good    = "0123456789abcdef0123456789abcdef-good"
		goodNxt = "0123456789abcdef0123456789abcdef-good-next"
	)
	t.Setenv("MEMBER_READER_TOKEN_GOOD", good)
	t.Setenv("MEMBER_READER_TOKEN_GOOD_NEXT", goodNxt)
	t.Setenv("MEMBER_READER_TOKEN_SHORT", readerToken+"-short")
	t.Setenv("MEMBER_READER_TOKEN_SHORT_NEXT", "abcdefghij")
	t.Setenv("MEMBER_READER_TOKEN_SIMPLE", readerToken+"-simple")
	t.Setenv("MEMBER_READER_TOKEN_SIMPLE_NEXT", strings.Repeat("ab", 20))
	t.Setenv("MEMBER_READER_TOKEN_SECRET", readerToken+"-secret")
	t.Setenv("MEMBER_READER_TOKEN_SECRET_NEXT", "0123456789abcdef0123456789abcdef") // SESSION_SECRET
	t.Setenv("MEMBER_READER_TOKEN_SAME", readerToken+"-same")
	t.Setenv("MEMBER_READER_TOKEN_SAME_NEXT", readerToken+"-same")
	t.Setenv("MEMBER_READER_TOKEN_TWIN_A", readerToken+"-twin-a")
	t.Setenv("MEMBER_READER_TOKEN_TWIN_A_NEXT", readerToken+"-twins-next")
	t.Setenv("MEMBER_READER_TOKEN_TWIN_B", readerToken+"-twin-b")
	t.Setenv("MEMBER_READER_TOKEN_TWIN_B_NEXT", readerToken+"-twins-next")
	t.Setenv("MEMBER_READER_TOKEN_TAKER", readerToken+"-taker")
	t.Setenv("MEMBER_READER_TOKEN_TAKER_NEXT", readerToken+"-victim")
	t.Setenv("MEMBER_READER_TOKEN_VICTIM", readerToken+"-victim")
	writeReadersFile(t, "good\tstaff\nshort\tstaff\nsimple\tstaff\nsecret\tstaff\nsame\tstaff\ntwin-a\tstaff\ntwin-b\tstaff\ntaker\tstaff\nvictim\tstaff\n")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	next := map[string]string{}
	for _, r := range c.MemberReaders {
		next[r.App] = r.NextToken
	}
	want := map[string]string{"good": goodNxt, "short": "", "simple": "", "secret": "", "same": "", "twin-a": "", "twin-b": "", "taker": ""}
	if len(next) != len(want) {
		t.Errorf("readers = %v", next)
	}
	for app, w := range want {
		if got, ok := next[app]; !ok || got != w {
			t.Errorf("%s: next token %q (present %v), want %q", app, got, ok, w)
		}
	}
	if len(c.UnusableMemberReaders) != 1 || c.UnusableMemberReaders[0].App != "victim" || c.UnusableMemberReaders[0].Problem != "The token is the same as the token for taker; each app needs its own." {
		t.Errorf("unusable = %+v", c.UnusableMemberReaders)
	}
	text := strings.Join(*logs, "\n")
	for _, w := range []string{
		`the gateway ignores MEMBER_READER_TOKEN_SHORT_NEXT and accepts only MEMBER_READER_TOKEN_SHORT from "short". The token is shorter than 32 characters.`,
		`the gateway ignores MEMBER_READER_TOKEN_SIMPLE_NEXT and accepts only MEMBER_READER_TOKEN_SIMPLE from "simple". The token is too simple`,
		`the gateway ignores MEMBER_READER_TOKEN_SECRET_NEXT and accepts only MEMBER_READER_TOKEN_SECRET from "secret". The token is the same as another of the gateway's secrets`,
		"MEMBER_READER_TOKEN_SAME_NEXT is the same as MEMBER_READER_TOKEN_SAME, so the gateway ignores it",
		"MEMBER_READER_TOKEN_TWIN_A_NEXT is the same as a token for twin-b, so the gateway ignores it",
		"MEMBER_READER_TOKEN_TWIN_B_NEXT is the same as a token for twin-a, so the gateway ignores it",
		"MEMBER_READER_TOKEN_TAKER_NEXT is the same as a token for victim, so the gateway ignores it",
		`the gateway refuses reads from "victim"`,
	} {
		if !strings.Contains(text, w) {
			t.Errorf("the log lacks %q:\n%s", w, text)
		}
	}
	for _, secret := range []string{readerToken, "abcdefghij", "abababab", "0123456789abcdef"} {
		if strings.Contains(text, secret) {
			t.Errorf("a token reached the log: %q", text)
		}
	}
}
