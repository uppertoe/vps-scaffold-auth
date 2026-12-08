//go:build demo

package demo

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

// sink is a minimal SMTP listener for the tests: it records each session's
// RCPT lines and data, and can refuse RCPT with a reply of its choosing.
type sink struct {
	ln     net.Listener
	mu     sync.Mutex
	conns  int
	rcpts  []string
	data   []string
	refuse string // a whole reply line for RCPT, such as "550 5.1.1 the code is 123456"
}

func newSink(t *testing.T) *sink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &sink{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.mu.Unlock()
			go s.serve(c)
		}
	}()
	return s
}

func (s *sink) serve(c net.Conn) {
	defer c.Close()
	rd := bufio.NewReader(c)
	say := func(l string) { fmt.Fprintf(c, "%s\r\n", l) }
	say("220 sink")
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
			say("250 sink")
		case strings.HasPrefix(up, "RCPT"):
			s.mu.Lock()
			s.rcpts = append(s.rcpts, strings.TrimSpace(line))
			refuse := s.refuse
			s.mu.Unlock()
			if refuse != "" {
				say(refuse)
			} else {
				say("250 ok")
			}
		case strings.HasPrefix(up, "DATA"):
			say("354 go on")
			var b strings.Builder
			for {
				l, err := rd.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.data = append(s.data, b.String())
			s.mu.Unlock()
			say("250 kept")
		case strings.HasPrefix(up, "QUIT"):
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

const persona = "alex.morgan.abcdefghij@demo.example.invalid"

func capture(s *sink) *Capture {
	return &Capture{Addr: s.ln.Addr().String(), Live: func(_ context.Context, a string) (string, bool, error) {
		if a == persona {
			return "wworkspace", true, nil
		}
		return "", false, nil
	}}
}

func codeMessage(to string) email.Message {
	return email.Message{To: to, Subject: "Your sign-in code", Text: "Your code is 482913.", HTML: "<p>482913</p>",
		OTPCode: "482913", OTPOrigin: "https://auth.demo.test"}
}

// H8: only a live persona's address is sent to, before any connection; one
// recipient; the workspace header once.
func TestCaptureSendsOnlyToALivePersona(t *testing.T) {
	s := newSink(t)
	c := capture(s)
	for _, to := range []string{"amy@example.com", "x@demo.example.invalid", "alex.morgan.zzzzzzzzzz@demo.example.invalid",
		persona + ", boss@example.com", "<" + persona + ">", persona + "\r\nRCPT TO:<boss@example.com>"} {
		if err := c.Send(context.Background(), codeMessage(to)); !errors.Is(err, ErrNotAPersona) {
			t.Errorf("%q: %v", to, err)
		}
	}
	s.mu.Lock()
	if s.conns != 0 {
		t.Errorf("%d connections for refused recipients", s.conns)
	}
	s.mu.Unlock()
	if err := c.Send(context.Background(), codeMessage(strings.ToUpper(persona))); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.rcpts) != 1 || !strings.Contains(s.rcpts[0], "<"+persona+">") {
		t.Errorf("RCPT lines %q", s.rcpts)
	}
	if len(s.data) != 1 || strings.Count(s.data[0], WorkspaceHeader+": ") != 1 || !strings.HasPrefix(s.data[0], WorkspaceHeader+": wworkspace\r\n") {
		t.Errorf("the message: %.200q", s.data)
	}
}

// F: a refusal is reported and logged by its numeric code only, never by
// the listener's text, and nothing logs the code.
func TestCaptureLogsNoCodeOrReply(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(prev)
	s := newSink(t)
	c := capture(s)
	if err := c.Send(context.Background(), codeMessage(persona)); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.refuse = "550 5.1.1 secret-reply-text 482913"
	s.mu.Unlock()
	err := c.Send(context.Background(), codeMessage(persona))
	if err == nil || !strings.Contains(err.Error(), "550") || strings.Contains(err.Error(), "secret-reply-text") || strings.Contains(err.Error(), "482913") {
		t.Errorf("the refusal: %v", err)
	}
	slog.Error("send code", "err", err) // as the gateway logs a failed send
	out := buf.String()
	for _, bad := range []string{"482913", "secret-reply-text", persona} {
		if strings.Contains(out, bad) {
			t.Errorf("the log holds %q: %s", bad, out)
		}
	}
	// A listener that cannot be reached.
	bad := &Capture{Addr: "127.0.0.1:1", Live: c.Live}
	if err := bad.Send(context.Background(), codeMessage(persona)); err == nil || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("an unreachable listener: %v", err)
	}
}

// Even if the persona lookup said yes to anything, an address outside the
// persona grammar is never sent to.
func TestCaptureChecksTheGrammarFirst(t *testing.T) {
	s := newSink(t)
	c := &Capture{Addr: s.ln.Addr().String(), Live: func(context.Context, string) (string, bool, error) { return "wworkspace", true, nil }}
	for _, to := range []string{"amy@example.com", "alex.morgan.abc@demo.example.invalid", "x@demo.example.invalid"} {
		if err := c.Send(context.Background(), codeMessage(to)); !errors.Is(err, ErrNotAPersona) {
			t.Errorf("%q: %v", to, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns != 0 {
		t.Errorf("%d connections for addresses outside the grammar", s.conns)
	}
}
