package email

import (
	"context"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
)

// The development log backend writes the recipient through logsafe, so an
// address with a line break cannot write a log line of its own (ASVS
// V16.4.1); the subject and text are JSON strings, their line breaks escaped.
func TestLogSenderCannotForgeALine(t *testing.T) {
	buf := proclogtest.Capture(t)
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
	for _, r := range buf.Records(t) {
		if r["msg"] != "[email:log]" || r["to"] != "a@example.com  FORGED to=admin@example.com " {
			t.Errorf("record = %v", r)
		}
	}
}
