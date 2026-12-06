package breakglass

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

// stalledSender blocks until its context ends, like a relay that never answers.
type stalledSender struct{}

func (stalledSender) Send(ctx context.Context, _ email.Message) error {
	<-ctx.Done()
	return ctx.Err()
}

// A stalled mail relay must not delay or starve the webhook: the two channels
// have independent deadlines and run independently.
func TestWebhookDeliversWhileEmailStalls(t *testing.T) {
	hit := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- struct{}{}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	n := NewNotifier(stalledSender{}, []string{"oncall@example.com"}, srv.URL, time.Second)
	n.blocked = func(net.IP) bool { return false } // the test server is on loopback
	n.Notify(UseEvent{Label: "Lab 1", Outcome: "granted", Time: time.Now()})

	select {
	case <-hit:
	case <-time.After(2 * time.Second):
		t.Fatal("webhook was not delivered while email stalled")
	}
}

// A webhook whose hostname resolves to a blocked address is never connected
// to, even though the literal-address check at the settings form cannot see
// through the name. The test server listens on loopback; "localhost" resolves
// there, and the default guard refuses it.
func TestWebhookRefusesNameResolvingToBlockedAddress(t *testing.T) {
	hit := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- struct{}{}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	byName := "http://" + strings.Replace(u.Host, "127.0.0.1", "localhost", 1)

	n := NewNotifier(nil, nil, byName, time.Second)
	// Record what the guard refused, so a resolver that cannot resolve the
	// name at all does not pass this test by silence.
	refused := make(chan net.IP, 4)
	guard := n.blocked
	n.blocked = func(ip net.IP) bool {
		b := guard(ip)
		if b {
			select {
			case refused <- ip:
			default:
			}
		}
		return b
	}
	n.Notify(UseEvent{Label: "Lab 1", Time: time.Now()})
	select {
	case <-hit:
		t.Fatal("webhook reached a blocked destination through a hostname")
	case ip := <-refused:
		if !ip.IsLoopback() {
			t.Fatalf("guard refused %s, want a loopback address", ip)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("neither delivered nor refused: the name may not have resolved, so nothing was proven")
	}
}

// A redirect is not followed: the destination that was checked is the only one
// connected to.
func TestWebhookDoesNotFollowRedirects(t *testing.T) {
	hit := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- r.URL.Path
		if r.URL.Path == "/hook" {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}
	}))
	defer srv.Close()
	n := NewNotifier(nil, nil, srv.URL+"/hook", time.Second)
	n.blocked = func(net.IP) bool { return false }
	n.Notify(UseEvent{Label: "Lab 1", Time: time.Now()})
	if p := <-hit; p != "/hook" {
		t.Fatalf("first request path = %q", p)
	}
	select {
	case p := <-hit:
		t.Fatalf("redirect was followed to %q", p)
	case <-time.After(time.Second):
	}
}

// A completed delivery leaves no connection behind: the one-shot client sends
// Connection: close and shuts its transport down once the response is read.
func TestWebhookLeavesNoIdleConnection(t *testing.T) {
	var mu sync.Mutex
	opened, closed := 0, 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.Config.ConnState = func(c net.Conn, st http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch st {
		case http.StateNew:
			opened++
		case http.StateClosed:
			closed++
		}
	}
	srv.Start()
	defer srv.Close()

	const deliveries = 6
	for i := 0; i < deliveries; i++ {
		n := NewNotifier(nil, nil, srv.URL, time.Second)
		n.blocked = func(net.IP) bool { return false }
		n.Notify(UseEvent{Label: "Lab 1", Time: time.Now()})
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		o, cl := opened, closed
		mu.Unlock()
		if o >= deliveries && cl == o {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("connections opened=%d closed=%d after %d deliveries; idle connections retained", o, cl, deliveries)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// recordingSender keeps every message.
type recordingSender struct {
	mu  sync.Mutex
	got []email.Message
}

func (r *recordingSender) Send(_ context.Context, m email.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, m)
	return nil
}

// The email about a use keeps its plain text exactly, and carries the HTML
// that WithHTML lays out from the same sentence and facts.
func TestUseEmailTextAndHTML(t *testing.T) {
	rs := &recordingSender{}
	at := time.Date(2026, 12, 7, 3, 4, 5, 0, time.UTC)
	var seen []Fact
	n := NewNotifier(rs, []string{"oncall@example.com"}, "", time.Second).WithHTML(func(subject, first string, facts []Fact, when time.Time) string {
		seen = facts
		return "<p>" + subject + "|" + first + "|" + when.Format(time.RFC3339) + "</p>"
	})
	n.sendEmails(context.Background(), UseEvent{Label: "Lab 1", Outcome: "granted", ClientIP: "10.0.0.9", UserAgent: "UA", Time: at})
	if len(rs.got) != 1 {
		t.Fatalf("sent %d", len(rs.got))
	}
	m := rs.got[0]
	want := "A break-glass code was used.\n\nLocation: Lab 1\nOutcome: granted\nClient IP: 10.0.0.9\nUser agent: UA\nTime: 2026-12-07T03:04:05Z\n"
	if m.Subject != "Break-glass used: Lab 1" || m.Text != want {
		t.Fatalf("subject %q, text %q", m.Subject, m.Text)
	}
	if m.HTML != "<p>Break-glass used: Lab 1|A break-glass code was used.|2026-12-07T03:04:05Z</p>" || len(seen) != 5 || seen[3] != (Fact{"User agent", "UA"}) {
		t.Fatalf("html %q, facts %+v", m.HTML, seen)
	}
	// Without WithHTML, the email is plain text alone.
	rs.got = nil
	NewNotifier(rs, []string{"oncall@example.com"}, "", time.Second).sendEmails(context.Background(), UseEvent{Label: "Lab 1", Time: at})
	if len(rs.got) != 1 || rs.got[0].HTML != "" {
		t.Fatalf("got %+v", rs.got)
	}
}
