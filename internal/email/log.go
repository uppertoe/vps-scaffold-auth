package email

import (
	"context"
	"log"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
)

// LogSender writes messages to the process log instead of sending them. It is
// for local development and CI end-to-end tests, where the OTP code is read
// back from the container logs. Never use in production.
type LogSender struct{}

// Send logs the message (including the body that carries the code).
func (s *LogSender) Send(ctx context.Context, msg Message) error {
	if v := OTPTokenHeader(msg); v != "" {
		log.Printf("[email:log] to=%s subject=%q text=%q otp_token=%q", logsafe.Value(msg.To), msg.Subject, msg.Text, v)
		return nil
	}
	log.Printf("[email:log] to=%s subject=%q text=%q", logsafe.Value(msg.To), msg.Subject, msg.Text)
	return nil
}
