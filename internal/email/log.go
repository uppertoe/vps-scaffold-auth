package email

import (
	"context"
	"log/slog"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
)

// LogSender writes messages to the process log instead of sending them. It is
// for local development and CI end-to-end tests, where the OTP code is read
// back from the container logs. Never use in production.
type LogSender struct{}

// Send logs the message (including the body that carries the code).
func (s *LogSender) Send(ctx context.Context, msg Message) error {
	if v := OTPTokenHeader(msg); v != "" {
		slog.Info("[email:log]", "to", logsafe.Value(msg.To), "subject", msg.Subject, "text", msg.Text, "otp_token", v)
		return nil
	}
	slog.Info("[email:log]", "to", logsafe.Value(msg.To), "subject", msg.Subject, "text", msg.Text)
	return nil
}
