package server

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// refusingRelay refuses every message with a reply that tries to write log
// lines of its own, as a mail relay's reply, which the error wraps, could.
type refusingRelay struct{}

func (refusingRelay) Send(context.Context, email.Message) error {
	return errors.New("550 refused\r\n2026/12/06 00:00:00 FORGED sign-in for admin@example.com\u2028\u202e")
}

// A value from a request, the database or another server cannot write a log
// line of its own or reorder one (ASVS V16.4.1): the error from a refused
// sign-in code, which wraps the relay's reply, is cleaned by logErr.
func TestLogLinesCarryNoLineBreaks(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	logged := proclogtest.Capture(t)
	srv, _ := testServer(t)
	srv.sender = refusingRelay{}
	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"user@example.com"}})
	waitForMail(t, srv)

	got := logged.String()
	if sendCodeRecord(t, logged, "550 refused") == nil {
		t.Fatalf("the refused code was not logged: %q", got)
	}
	for _, rec := range logged.Records(t) {
		if strings.Contains(proclogValues(rec), "FORGED") && !isSendCode(rec, "550 refused") {
			t.Errorf("the relay's reply wrote a record of its own: %v", rec)
		}
	}
	if strings.ContainsAny(got, "\r\u2028\u202e") {
		t.Errorf("the log carries a line break or a bidirectional control: %q", got)
	}
}

// saveCodeFails is a store whose code writes fail with an error that tries
// to write log lines of its own.
type saveCodeFails struct{ store.Store }

func (saveCodeFails) SaveCode(context.Context, string, string, time.Time) error {
	return errors.New("disk I/O\r\n2026/12/06 00:00:00 FORGED code saved\u2028\u202e")
}

// The line for a code that could not be saved ("send code to …") carries the
// store's error cleaned, on one line.
func TestSendCodeLogLineCarriesNoLineBreak(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	logged := proclogtest.Capture(t)
	srv, _ := testServer(t)
	srv.store = saveCodeFails{srv.store}
	newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {"user@example.com"}})

	got := logged.String()
	want := "disk I/O  2026/12/06 00:00:00 FORGED code saved  "
	if rec := sendCodeRecord(t, logged, want); rec == nil || rec["err"] != want {
		t.Fatalf("log = %q, want a send code record with err %q", got, want)
	}
	if strings.ContainsAny(got, "\r\u2028\u202e") || strings.Contains(got, "\n2026/12/06 00:00:00 FORGED") || strings.Count(got, "\n") != len(logged.Records(t)) {
		t.Errorf("the store's error wrote a line of its own: %q", got)
	}
}

// isSendCode reports whether rec is a record of the code to
// user@example.com not being sent, whose error begins with errPrefix.
func isSendCode(rec map[string]any, errPrefix string) bool {
	msg, _ := rec["msg"].(string)
	e, _ := rec["err"].(string)
	return strings.HasPrefix(msg, "send") && strings.Contains(proclogValues(rec), "user@example.com") && strings.HasPrefix(e, errPrefix)
}

// sendCodeRecord is the first isSendCode record in the log, or nil.
func sendCodeRecord(t *testing.T, logged *proclogtest.Buffer, errPrefix string) map[string]any {
	t.Helper()
	for _, rec := range logged.Records(t) {
		if isSendCode(rec, errPrefix) {
			return rec
		}
	}
	return nil
}

// proclogValues is every string value of rec, joined.
func proclogValues(rec map[string]any) string {
	var b strings.Builder
	for _, v := range rec {
		if s, ok := v.(string); ok {
			b.WriteString(s)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
