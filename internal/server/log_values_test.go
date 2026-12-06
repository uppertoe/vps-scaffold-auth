package server

import (
	"context"
	"errors"
	"log"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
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
	var logged lockedBuffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	srv, _ := testServer(t)
	srv.sender = refusingRelay{}
	c := newClient(t, srv.Handler())
	c.postForm("/request", url.Values{"email": {"user@example.com"}})
	waitForMail(t, srv)

	got := logged.String()
	if !strings.Contains(got, "send code to user@example.com: 550 refused") {
		t.Fatalf("the refused code was not logged: %q", got)
	}
	for _, line := range strings.Split(strings.TrimSuffix(got, "\n"), "\n") {
		if strings.Contains(line, "FORGED") && !strings.Contains(line, "send code to user@example.com: 550 refused") {
			t.Errorf("the relay's reply wrote a line of its own: %q", line)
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
	var logged lockedBuffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	srv, _ := testServer(t)
	srv.store = saveCodeFails{srv.store}
	newClient(t, srv.Handler()).postForm("/request", url.Values{"email": {"user@example.com"}})

	got := logged.String()
	want := "send code to user@example.com: disk I/O  2026/12/06 00:00:00 FORGED code saved  "
	if !strings.Contains(got, want) {
		t.Fatalf("log = %q, want a line with %q", got, want)
	}
	if strings.ContainsAny(got, "\r\u2028\u202e") || strings.Contains(got, "\n2026/12/06 00:00:00 FORGED") {
		t.Errorf("the store's error wrote a line of its own: %q", got)
	}
}
