package email

import (
	"bytes"
	"context"
	"log"
	"os"
	"strings"
	"testing"
)

// The development log backend writes the recipient through logsafe, so an
// address with a line break cannot write a log line of its own (ASVS
// V16.4.1); the subject and text are quoted with %q.
func TestLogSenderCannotForgeALine(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	forged := "a@example.com\r\nFORGED to=admin@example.com\u2028"
	s := &LogSender{}
	if err := s.Send(context.Background(), Message{To: forged, Subject: "S\nx", Text: "T\ny"}); err != nil {
		t.Fatal(err)
	}
	m := Message{To: forged, Subject: "S", Text: "T", OTPCode: "123456", OTPOrigin: "https://auth.example.com"}
	if OTPTokenHeader(m) == "" {
		t.Fatal("the second message carries no OTP token, so the second form is not reached")
	}
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 2 || strings.ContainsAny(got, "\r\u2028") {
		t.Fatalf("log = %q, want two lines and no raw line break", got)
	}
	for _, l := range lines {
		if !strings.Contains(l, "[email:log] to=a@example.com  FORGED") {
			t.Errorf("line = %q", l)
		}
	}
}
