//go:build demo

package demo

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

// TeamHeader names the team a captured message belongs to. The
// capture listener takes the recipient's team from its own registry and
// uses this header only to check it. The string stays "X-Backbar-Workspace":
// it is a contract with Circuit's mail/capture.go listener, in another
// repository, and is renamed with Circuit at step 5 of design-docs/teams.md.
const TeamHeader = "X-Backbar-Workspace"

// CaptureFrom is the sender of every captured sign-in message.
const CaptureFrom = "Sign-in <signin@" + AddressDomain + ">"

// ErrNotAPersona is the capture transport's refusal of a recipient that is
// not a live persona's address. Nothing is sent and no connection is made.
var ErrNotAPersona = errors.New("capture: the recipient is not a live persona")

// Capture sends each message to the capture listener on the Front desk's
// network, over SMTP, and to nothing else. It sends only to a live persona's
// address, one recipient a message, with the persona's team written
// once in TeamHeader. It never logs a message's body or the listener's
// replies, only their numeric codes.
type Capture struct {
	// Addr is the capture listener, an IP address and port.
	Addr string
	// Live returns the team of the live persona holding an address, or
	// false when no live persona holds it.
	Live func(ctx context.Context, address string) (team string, ok bool, err error)
	// Timeout bounds one message's exchange; zero means ten seconds.
	Timeout time.Duration
}

// Send sends msg to the capture listener.
func (c *Capture) Send(ctx context.Context, msg email.Message) error {
	to := strings.ToLower(strings.TrimSpace(msg.To))
	if !ValidAddress(to) {
		return ErrNotAPersona
	}
	team, ok, err := c.Live(ctx, to)
	if err != nil {
		return errors.New("capture: the persona could not be looked up")
	}
	if !ok || !validTeam(team) {
		return ErrNotAPersona
	}
	msg.To = to
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", c.Addr)
	if err != nil {
		return errors.New("capture: the listener could not be reached")
	}
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	host, _, _ := net.SplitHostPort(c.Addr)
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return replyErr("greeting", err)
	}
	defer cl.Close()
	if err := cl.Mail("signin@" + AddressDomain); err != nil {
		return replyErr("MAIL", err)
	}
	if err := cl.Rcpt(to); err != nil {
		return replyErr("RCPT", err)
	}
	wc, err := cl.Data()
	if err != nil {
		return replyErr("DATA", err)
	}
	// The team header comes first and once; the message the gateway
	// builds never carries one of its own.
	mime, err := email.BuildMIME(CaptureFrom, msg)
	if err != nil {
		return err
	}
	body := append([]byte(TeamHeader+": "+team+"\r\n"), mime...)
	if _, err := wc.Write(body); err != nil {
		return errors.New("capture: the message could not be written")
	}
	if err := wc.Close(); err != nil {
		return replyErr("end of DATA", err)
	}
	if err := cl.Quit(); err != nil {
		return replyErr("QUIT", err)
	}
	slog.Debug("capture: a message was delivered", "team", team)
	return nil
}

// replyErr is a refusal by the listener, naming the step and the reply's
// numeric code only: the reply's text, which a listener could fill with
// anything, is never kept.
func replyErr(step string, err error) error {
	var te *textproto.Error
	if errors.As(err, &te) {
		return fmt.Errorf("capture: the listener refused %s with %d", step, te.Code)
	}
	return fmt.Errorf("capture: the exchange failed at %s", step)
}

// validTeam is the team rule, ^[a-z][a-z0-9_-]{0,63}$.
func validTeam(t string) bool {
	if len(t) == 0 || len(t) > 64 || t[0] < 'a' || t[0] > 'z' {
		return false
	}
	for i := 1; i < len(t); i++ {
		c := t[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
