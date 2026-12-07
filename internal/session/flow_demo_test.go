//go:build demo

package session

import (
	"net/http/httptest"
	"testing"
	"time"
)

// A demonstration build never reads a flow cookie under its old, unprefixed
// name: a sign-in state there must be one it set itself.
func TestDemoBuildReadsNoOldFlowName(t *testing.T) {
	m := NewManager(testSecret, time.Hour, 30*time.Minute, ".example.com", true)
	now := time.Unix(1_700_000_000, 0)
	rec := httptest.NewRecorder()
	m.SetState(rec, State{Email: "a@example.com"}, time.Minute, now)
	old := rec.Result().Cookies()[0]
	old.Name = StateCookie
	if st, ok := m.ReadState(flowRequest(old), now); ok {
		t.Errorf("a state under the old name was read: %+v", st)
	}
}
