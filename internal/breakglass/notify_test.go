package breakglass

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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

// The email about a use is the one WithEmail writes; without it, it is the
// plain text below. Either way the webhook's JSON keeps the raw User-Agent
// and the time in UTC as RFC 3339.
func TestUseEmailAndWebhook(t *testing.T) {
	at := time.Date(2026, 12, 7, 3, 4, 5, 0, time.UTC)
	ev := UseEvent{Label: "Lab 1", Outcome: "granted", ClientIP: "10.0.0.9", UserAgent: "Mozilla/5.0 (iPhone) Safari/604.1", Time: at}

	rs := &recordingSender{}
	var got UseEvent
	NewNotifier(rs, []string{"oncall@example.com"}, "", time.Second).WithEmail(func(e UseEvent) (string, string, string) {
		got = e
		return "S", "T", "<p>H</p>"
	}).sendEmails(context.Background(), ev)
	if len(rs.got) != 1 || rs.got[0].Subject != "S" || rs.got[0].Text != "T" || rs.got[0].HTML != "<p>H</p>" || got != ev {
		t.Fatalf("with WithEmail: %+v, event %+v", rs.got, got)
	}

	rs = &recordingSender{}
	NewNotifier(rs, []string{"oncall@example.com"}, "", time.Second).sendEmails(context.Background(), ev)
	want := "A break-glass code was used.\n\nLocation: Lab 1\nOutcome: granted\nClient IP: 10.0.0.9\nUser agent: Mozilla/5.0 (iPhone) Safari/604.1\nTime: 2026-12-07T03:04:05Z\n"
	if len(rs.got) != 1 || rs.got[0].Subject != "Break-glass used: Lab 1" || rs.got[0].Text != want || rs.got[0].HTML != "" {
		t.Fatalf("without WithEmail: %+v", rs.got)
	}

	body := make(chan string, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body <- string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer hook.Close()
	n := NewNotifier(nil, nil, hook.URL, time.Second).WithEmail(func(UseEvent) (string, string, string) { return "", "", "" })
	n.blocked = func(net.IP) bool { return false }
	n.sendWebhook(context.Background(), ev)
	select {
	case b := <-body:
		if !strings.Contains(b, `"user_agent":"Mozilla/5.0 (iPhone) Safari/604.1"`) || !strings.Contains(b, `"time":"2026-12-07T03:04:05Z"`) {
			t.Fatalf("webhook body = %s", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook")
	}
}

// refusingSender refuses every message with an error that tries to write a
// log line of its own, as a relay's reply could.
type refusingSender struct{}

func (refusingSender) Send(context.Context, email.Message) error {
	return errors.New("550 refused\nFORGED line\u2028\u202e")
}

// The notifier's log lines carry no line break from a relay's reply or a
// recipient (ASVS V16.4.1), and never the webhook's address, which may carry
// a token, even when the request to it fails.
func TestNotifierLogLines(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	log.SetOutput(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}))
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	n := NewNotifier(refusingSender{}, []string{"on\ncall@example.com"}, "http://127.0.0.1:1/hook/t0ken", time.Second)
	n.sendEmails(context.Background(), UseEvent{Label: "Lab 1", Time: time.Now()})
	n.sendWebhook(context.Background(), UseEvent{Label: "Lab 1", Time: time.Now()})
	bad := NewNotifier(nil, nil, "http://exa mple.com/t0ken", time.Second)
	bad.sendWebhook(context.Background(), UseEvent{Label: "Lab 1", Time: time.Now()})

	mu.Lock()
	got := buf.String()
	mu.Unlock()
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if !strings.Contains(line, "breakglass notify: ") {
			t.Errorf("a log line was written by a value: %q", line)
		}
	}
	if strings.ContainsAny(got, "\u2028\u202e") {
		t.Errorf("log carries a line separator or a bidirectional control: %q", got)
	}
	if strings.Count(got, "breakglass notify: ") != 3 {
		t.Errorf("log = %q, want the email, the webhook and the bad address", got)
	}
	if strings.Contains(got, "t0ken") {
		t.Errorf("log carries the webhook's address: %q", got)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
