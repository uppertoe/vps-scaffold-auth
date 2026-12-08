package breakglass

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
)

// panicTransport panics on every request.
type panicTransport struct{}

func (panicTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("test: the webhook panicked")
}

// A card's webhook that panics is logged, and the gateway carries on (ASVS
// V16.5.4); were it not recovered, the test binary would exit.
func TestPanickingNoticesAreRecovered(t *testing.T) {
	logs := proclogtest.Capture(t)
	n := NewNotifier("https://hooks.example.com/x", time.Second)
	n.httpClient = &http.Client{Transport: panicTransport{}}
	n.Notify(UseEvent{Label: "Lab 1", Outcome: "granted", Time: time.Now()})
	for _, want := range []string{
		"panic in break-glass webhook, recovered: test: the webhook panicked",
	} {
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(logs.String(), want) {
			if time.Now().After(deadline) {
				t.Fatalf("log lacks %q: %q", want, logs.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}
