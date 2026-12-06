package config

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
)

// MemberReader is an app allowed to ask the gateway who is in some groups,
// for work it does outside a request (a weekly digest, say). Readers are
// configured here, on the server, and never from the admin pages.
type MemberReader struct {
	App   string // the app's name, used in the audit
	Token string // bearer token the app sends
	// NextToken is the token the app moves to during a rotation
	// (MemberReaderNextTokenEnv), accepted alongside Token; empty otherwise.
	NextToken string
	Groups    []string // the groups the app may read, each once approved
}

// UnusableMemberReader is a read the gateway refuses that the App feeds page
// lists: an app without a usable token, whose every read is refused as an
// unknown token.
type UnusableMemberReader struct {
	App      string
	Groups   []string
	TokenEnv string // the environment variable the app's token belongs in
	Problem  string // why the token cannot be used, as a sentence
}

// MemberReaderTokenEnv is the environment variable holding a reader's token:
// MEMBER_READER_TOKEN_ plus the app name upper-cased with "-" as "_".
func MemberReaderTokenEnv(app string) string {
	return "MEMBER_READER_TOKEN_" + strings.ToUpper(strings.ReplaceAll(app, "-", "_"))
}

// MemberReaderNextTokenEnv is the environment variable holding the token a
// reader moves to during a rotation: MemberReaderTokenEnv(app) plus "_NEXT".
func MemberReaderNextTokenEnv(app string) string {
	return MemberReaderTokenEnv(app) + "_NEXT"
}

// DefaultMembersListenAddr is where the members endpoint listens when
// MEMBER_READERS_FILE is set. Caddy proxies only LISTEN_ADDR, so this port is
// reachable only from the Docker network.
const DefaultMembersListenAddr = "auth-members:8081"

// sameListener reports whether two listen addresses would share a port, so
// the members endpoint can never be served where Caddy proxies.
func sameListener(a, b string) bool {
	return listenPort(a) != 0 && listenPort(a) == listenPort(b)
}

// listenPort is the port number of a listen address (":http" is 80,
// "08080" is 8080), or 0 if it has none.
func listenPort(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := net.LookupPort("tcp", p)
	if err != nil {
		return 0
	}
	return n
}

// readMemberReadersFile reads MEMBER_READERS_FILE, the scaffold-rendered list
// of the groups each app may read: one "app<TAB>group" row per line, with
// blank lines and lines starting with "#" skipped. It returns each app's
// groups in file order, without repeats, the apps in file order, and whether
// the whole file was read.
//
// Like the other rendered manifests (APP_ROLES_FILE, ROUTE_ACCESS_FILE), the
// file never stops the gateway from starting: a missing or unreadable file is
// logged and read as empty, and a malformed row, a bad name or a base role is
// logged and skipped. A gateway that refused to start would take sign-in away
// from every app on the server.
func readMemberReadersFile(path string, logf func(string, ...any)) (map[string][]string, []string, bool) {
	groups := map[string][]string{}
	var order []string
	if path == "" {
		return groups, nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		logf("ERROR member readers: %v; no app may read group members through MEMBER_READERS_FILE until the file can be read", err)
		return groups, nil, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 2 {
			logf("ERROR member readers: %s line %d: want app<TAB>group; the line is skipped", path, n)
			continue
		}
		app := strings.ToLower(strings.TrimSpace(fields[0]))
		g := strings.ToLower(strings.TrimSpace(fields[1]))
		if !feedGroupName.MatchString(app) {
			logf("ERROR member readers: %s line %d: %q is not a usable app name; the line is skipped", path, n, app)
			continue
		}
		if !authz.ValidGroupName(g) || authz.IsReservedGroup(g) {
			logf("ERROR member readers: %s line %d: %q may not read %q; the line is skipped", path, n, app, g)
			continue
		}
		if _, seen := groups[app]; !seen {
			order = append(order, app)
		}
		if !containsString(groups[app], g) {
			groups[app] = append(groups[app], g)
		}
	}
	if err := sc.Err(); err != nil {
		logf("ERROR member readers: reading %s: %v; the rows before the problem are used", path, err)
		return groups, order, false
	}
	return groups, order, true
}

// Problems shown on the App feeds page for an app whose reads the gateway
// refuses (see UnusableMemberReader).
const (
	ProblemNoToken      = "The gateway has no token for this app."
	ProblemShortToken   = "The token is shorter than 32 characters."
	ProblemSimpleToken  = "The token is too simple; use 32 or more random characters, such as the output of openssl rand -hex 32."
	ProblemSecretToken  = "The token is the same as another of the gateway's secrets; each app needs its own."
	problemSharedFormat = "The token is the same as the token for %s; each app needs its own."
)

// minTokenSymbols is the fewest distinct characters a reader's token may
// have: more than eight. A token from openssl rand -hex 32 has sixteen; a
// typed or repeated string fails.
const minTokenSymbols = 9

// tokenProblem returns why a reader's token cannot be used, or "" when it
// can. secrets are the gateway's other secrets, which no token may equal.
func tokenProblem(token string, secrets []string) string {
	switch {
	case token == "":
		return ProblemNoToken
	case len(token) < 32:
		return ProblemShortToken
	case distinctBytes([]byte(token)) < minTokenSymbols:
		return ProblemSimpleToken
	}
	for _, s := range secrets {
		if s != "" && s == token {
			return ProblemSecretToken
		}
	}
	return ""
}

// fileMemberReaders makes the readers from the apps in MEMBER_READERS_FILE.
// Each app needs its token in MemberReaderTokenEnv(app), which must pass
// tokenProblem and which no other app may share. An app whose token does not
// is left without access, logged once and listed on the App feeds page, and
// is never fatal, so the other apps and sign-in carry on.
//
// During a rotation an app may also have a next token, in
// MemberReaderNextTokenEnv(app), which is accepted alongside the current one
// (ASVS V13.2.1). It passes the same checks, and may not be shared with
// another app's current or next token. A next token that fails them is
// logged and ignored, and the app keeps its current token. When one app's
// next token is another app's current token, the second app is refused as
// sharing its token, and the first app's next token is ignored while its
// current token is still accepted.
func fileMemberReaders(fileGroups map[string][]string, order []string, secrets []string, logf func(string, ...any)) ([]MemberReader, []UnusableMemberReader) {
	var unusable []UnusableMemberReader
	refuse := func(r MemberReader, problem string) {
		unusable = append(unusable, UnusableMemberReader{App: r.App, Groups: r.Groups, TokenEnv: MemberReaderTokenEnv(r.App), Problem: problem})
	}
	var added []MemberReader
	for _, app := range order {
		r := MemberReader{App: app, Groups: fileGroups[app]}
		r.Token = strings.TrimSpace(os.Getenv(MemberReaderTokenEnv(app)))
		if p := tokenProblem(r.Token, secrets); p != "" {
			refuse(r, p)
			continue
		}
		next := strings.TrimSpace(os.Getenv(MemberReaderNextTokenEnv(app)))
		switch p := tokenProblem(next, secrets); {
		case next == "":
		case next == r.Token:
			logf("ERROR member readers: %s is the same as %s, so the gateway ignores it; set it to a new token from openssl rand -hex 32, or remove it.",
				MemberReaderNextTokenEnv(app), MemberReaderTokenEnv(app))
		case p != "":
			logf("ERROR member readers: the gateway ignores %s and accepts only %s from %q. %s",
				MemberReaderNextTokenEnv(app), MemberReaderTokenEnv(app), app, p)
		default:
			r.NextToken = next
		}
		added = append(added, r)
	}
	// No two apps may share a token, current or next: every app whose
	// current token another app also has is left out, and a next token
	// another app also has is ignored.
	holders := map[string][]string{}
	for _, r := range added {
		holders[r.Token] = append(holders[r.Token], r.App)
		if r.NextToken != "" {
			holders[r.NextToken] = append(holders[r.NextToken], r.App)
		}
	}
	others := func(token, app string) []string {
		var names []string
		for _, o := range holders[token] {
			if o != app {
				names = append(names, o)
			}
		}
		sort.Strings(names)
		return names
	}
	var out []MemberReader
	for _, r := range added {
		if names := others(r.Token, r.App); len(names) > 0 {
			refuse(r, fmt.Sprintf(problemSharedFormat, strings.Join(names, ", ")))
			continue
		}
		if names := others(r.NextToken, r.App); r.NextToken != "" && len(names) > 0 {
			logf("ERROR member readers: %s is the same as a token for %s, so the gateway ignores it; each app needs its own.",
				MemberReaderNextTokenEnv(r.App), strings.Join(names, ", "))
			r.NextToken = ""
		}
		out = append(out, r)
	}
	sort.SliceStable(unusable, func(i, j int) bool { return unusable[i].App < unusable[j].App })
	for _, u := range unusable {
		logf("ERROR member readers: the gateway refuses reads from %q. %s Set %s to 32 or more random characters that no other app or setting uses, such as the output of openssl rand -hex 32, then recreate the gateway.",
			u.App, u.Problem, u.TokenEnv)
	}
	return out, unusable
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// logPrintf is the logger the file reading uses; tests replace it.
var logPrintf = proclog.Printf
