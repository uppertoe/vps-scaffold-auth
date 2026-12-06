package server

import (
	"bytes"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

const digestNextToken = "digest-app-next-token-0123456789abcdefghij"

// During a rotation an app's current and next tokens are both accepted, and
// each reads only that app's groups. The log says which of its tokens the
// app reads with, by setting name and never the token, at most once a
// minute for each token, so replicas alternating between the tokens cannot
// log at every read; a read refused by the per-app limit logs nothing. An
// app without a next token is never logged this way. Once the next token
// has been moved into the current setting and the old one removed, the old
// token is refused.
func TestMembersEndpointAcceptsTheNextToken(t *testing.T) {
	srv, _ := membersServer(t)
	clock := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return clock }
	srv.members = newMembersAPI([]config.MemberReader{
		{App: "digest", Token: digestToken, NextToken: digestNextToken, Groups: []string{"coordinators"}},
		{App: "other", Token: otherToken, Groups: []string{"reviewers"}},
	})
	h := srv.MembersHandler()
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	read := func(token, group string) int {
		t.Helper()
		return membersGet(h, "/v1/groups/"+group+"/members", token, nil).Code
	}
	const (
		cur = "members: digest read with its current token, MEMBER_READER_TOKEN_DIGEST\n"
		nxt = "members: digest read with its next token, MEMBER_READER_TOKEN_DIGEST_NEXT\n"
	)
	for i, step := range []struct {
		advance      time.Duration
		token, group string
		want         int
		logs         string
	}{
		{0, digestToken, "coordinators", http.StatusOK, cur},
		{0, digestToken, "coordinators", http.StatusOK, ""},
		{0, digestNextToken, "coordinators", http.StatusOK, nxt},
		{0, digestToken, "coordinators", http.StatusOK, ""}, // alternating replicas
		{0, digestNextToken, "coordinators", http.StatusOK, ""},
		{0, digestNextToken, "reviewers", http.StatusForbidden, ""},
		{0, otherToken, "reviewers", http.StatusOK, ""},
		{0, otherToken + "x", "reviewers", http.StatusUnauthorized, ""},
		{30 * time.Second, digestToken, "coordinators", http.StatusOK, ""},
		{30 * time.Second, digestToken, "coordinators", http.StatusOK, cur},
		{0, digestNextToken, "coordinators", http.StatusOK, nxt},
		{2 * time.Minute, digestNextToken, "coordinators", http.StatusOK, nxt},
	} {
		clock = clock.Add(step.advance)
		logged.Reset()
		if got := read(step.token, step.group); got != step.want {
			t.Errorf("step %d: reading %s with %.12s… = %d, want %d", i, step.group, step.token, got, step.want)
		}
		var lines []string
		for _, l := range strings.Split(logged.String(), "\n") {
			if i := strings.Index(l, "members: digest read with"); i >= 0 {
				lines = append(lines, l[i:]+"\n")
			}
		}
		if got := strings.Join(lines, ""); got != step.logs {
			t.Errorf("step %d: reading with %.12s… logged %q, want %q", i, step.token, got, step.logs)
		}
		for _, tok := range []string{digestToken, digestNextToken, otherToken} {
			if strings.Contains(logged.String(), tok) {
				t.Errorf("a token reached the log: %q", logged.String())
			}
		}
	}

	// A read the per-app limit refuses logs nothing.
	clock = clock.Add(2 * time.Minute)
	for srv.members.perApp.Allow("digest") {
	}
	logged.Reset()
	if got := read(digestToken, "coordinators"); got != http.StatusTooManyRequests {
		t.Errorf("past the per-app limit = %d", got)
	}
	if strings.Contains(logged.String(), "read with its") {
		t.Errorf("a refused read logged its token: %q", logged.String())
	}

	// The swap: the next token is now the current one, and the old token
	// is gone.
	srv.members = newMembersAPI([]config.MemberReader{
		{App: "digest", Token: digestNextToken, Groups: []string{"coordinators"}},
	})
	h = srv.MembersHandler()
	logged.Reset()
	if got := read(digestNextToken, "coordinators"); got != http.StatusOK {
		t.Errorf("the swapped token = %d", got)
	}
	if got := read(digestToken, "coordinators"); got != http.StatusUnauthorized {
		t.Errorf("the removed token = %d, want 401", got)
	}
	if strings.Contains(logged.String(), "read with its") {
		t.Errorf("an app without a next token was logged: %q", logged.String())
	}
}

// The next token is compared like the current one, and a prefix of it
// matches nothing.
func TestMembersReaderNextTokenComparison(t *testing.T) {
	api := newMembersAPI([]config.MemberReader{
		{App: "digest", Token: digestToken, NextToken: digestNextToken},
		{App: "other", Token: otherToken},
	})
	for token, want := range map[string]string{
		digestToken:          "digest current",
		digestNextToken:      "digest next",
		otherToken:           "other current",
		digestNextToken[:20]: "",
		"":                   "",
	} {
		r, next, ok := api.reader(token)
		got := ""
		if ok {
			got = r.app + map[bool]string{true: " next", false: " current"}[next]
		}
		if got != want {
			t.Errorf("reader(%.12q) = %q, want %q", token, got, want)
		}
	}
}
