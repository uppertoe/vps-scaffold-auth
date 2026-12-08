package ntfy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
)

func fast(c *Client) *Client { c.pause = time.Millisecond; return c }

func TestSendPostsTitleBodyAndToken(t *testing.T) {
	var gotTitle, gotAuth, gotBody string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotTitle, gotAuth, gotBody = r.Header.Get("Title"), r.Header.Get("Authorization"), string(b)
	}))
	defer ts.Close()
	if err := fast(New(ts.URL, "tk_x")).Send(t.Context(), "Title", "Body"); err != nil {
		t.Fatal(err)
	}
	if gotTitle != "Title" || gotAuth != "Bearer tk_x" || gotBody != "Body" {
		t.Errorf("title %q auth %q body %q", gotTitle, gotAuth, gotBody)
	}
}

// A refused or failed post is tried again, and a topic that never answers
// well is reported as an error, not dropped silently.
func TestSendRetriesThenReports(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) < 3 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}
	}))
	defer ts.Close()
	if err := fast(New(ts.URL, "")).Send(t.Context(), "T", "B"); err != nil || hits.Load() != 3 {
		t.Fatalf("err %v after %d hits, want success on the third", err, hits.Load())
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) }))
	defer down.Close()
	if err := fast(New(down.URL, "")).Send(t.Context(), "T", "B"); err == nil {
		t.Error("a refused alert reported no error")
	}
}

// With no topic, Alert logs the alert's title at error level, so an
// operator reading the log can see that it was not sent; it never
// panics or blocks.
func TestAlertWithoutATopicIsLogged(t *testing.T) {
	logs := proclogtest.Capture(t)
	New("", "").Alert("A thing happened", "body")
	var nilClient *Client
	nilClient.Alert("From a nil client", "body")
	got := logs.String()
	if !strings.Contains(got, "operator alert not sent: NTFY_URL is not set") || !strings.Contains(got, "A thing happened") || !strings.Contains(got, "From a nil client") {
		t.Errorf("log = %q", got)
	}
}

// A failed delivery is logged with the title, and never with the topic's
// address, which is a secret.
func TestAlertFailureIsLoggedWithoutTheAddress(t *testing.T) {
	logs := proclogtest.Capture(t)
	c := fast(New("http://127.0.0.1:1/secret-topic", ""))
	c.attempts = 2
	c.Alert("Lost alert", "body")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "operator alert not sent") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := logs.String()
	if !strings.Contains(got, "Lost alert") || strings.Contains(got, "secret-topic") {
		t.Errorf("log = %q", got)
	}
}
