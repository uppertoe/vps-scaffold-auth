package email

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// A From or To that sanitizeHeader would change, or that is not exactly one
// address, is refused: nothing is built and nothing is sent. Stripping would
// let the header and the SMTP envelope name different addresses, or send an
// empty From.
func TestAddressesAreRefusedNotCleaned(t *testing.T) {
	froms := map[string]string{
		"only controls":     "\x00\x01\x1b",
		"two addresses":     "auth@example.org, eve@example.org",
		"bidi override":     "auth\u202E@example.org",
		"CRLF":              "auth@example.org\r\nBcc: eve@example.org",
		"empty":             "",
		"invalid UTF-8":     "auth\xff@example.org",
		"not an address":    "auth",
		"C1 in the display": "Auth\u0085 <auth@example.org>",
	}
	for name, from := range froms {
		t.Run("from/"+name, func(t *testing.T) {
			if err := CheckFrom(from); !errors.Is(err, ErrFromAddress) {
				t.Errorf("CheckFrom(%q) = %v, want ErrFromAddress", from, err)
			}
			if _, err := BuildMIME(from, Message{To: "amy@example.org", Subject: "s", Text: "x"}); !errors.Is(err, ErrFromAddress) {
				t.Errorf("BuildMIME with From %q = %v, want ErrFromAddress", from, err)
			}
		})
	}
	tos := map[string]string{
		"bidi override": "amy\u202E@example.org",
		"two addresses": "amy@example.org, eve@example.org",
		"display name":  "Amy <amy@example.org>",
		"LF":            "amy@example.org\nBcc: eve@example.org",
		"tab":           "amy@example.org\t",
		"empty":         "",
		"isolate":       "\u2066amy@example.org",
	}
	for name, to := range tos {
		t.Run("to/"+name, func(t *testing.T) {
			if _, err := BuildMIME("auth@example.org", Message{To: to, Subject: "s", Text: "x"}); !errors.Is(err, ErrToAddress) {
				t.Errorf("BuildMIME with To %q = %v, want ErrToAddress", to, err)
			}
			// The SMTP host does not exist: a refusal comes before any dial,
			// so the error is the refusal and not a dial error.
			s := &SMTPSender{Host: "smtp.invalid", Port: 25, From: "auth@example.org"}
			if err := s.Send(context.Background(), Message{To: to, Subject: "s", Text: "x"}); !errors.Is(err, ErrToAddress) {
				t.Errorf("SMTP Send to %q = %v, want ErrToAddress", to, err)
			}
			r := &ResendSender{APIKey: "k", From: "auth@example.org", Client: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("sent") })}}
			if err := r.Send(context.Background(), Message{To: to, Subject: "s", Text: "x"}); !errors.Is(err, ErrToAddress) {
				t.Errorf("Resend Send to %q = %v, want ErrToAddress", to, err)
			}
		})
	}
}

// An ordinary From, bare or with a display name, and a bare To are accepted.
func TestOrdinaryAddressesAreAccepted(t *testing.T) {
	for _, from := range []string{"auth@example.org", "Sign-in <auth@example.org>", "\"Example Auth\" <auth@example.org>"} {
		if err := CheckFrom(from); err != nil {
			t.Errorf("CheckFrom(%q) = %v", from, err)
		}
		if _, err := BuildMIME(from, Message{To: "amy@example.org", Subject: "s", Text: "x"}); err != nil {
			t.Errorf("BuildMIME with From %q = %v", from, err)
		}
	}
}

// A From whose display name needs quoting, as earlier releases sent it
// malformed, is quoted rather than refused, so no operator has to change
// EMAIL_FROM. Anything that is not one clean `Name <address>` is still
// refused.
func TestNormalizeFromQuotesADisplayName(t *testing.T) {
	ok := map[string]string{
		"auth@example.org":                       "auth@example.org",
		"Sign-in <auth@example.org>":             "Sign-in <auth@example.org>",
		"Sign-in: Example <auth@example.org>":    `"Sign-in: Example" <auth@example.org>`,
		"Backbar @ Example <auth@example.org>":   `"Backbar @ Example" <auth@example.org>`,
		"Sign-in\tExample: x <auth@example.org>": `"Sign-in Example: x" <auth@example.org>`,
		`Say "hi": now <auth@example.org>`:       `"Say \"hi\": now" <auth@example.org>`,
		`Back\slash: x <auth@example.org>`:       `"Back\\slash: x" <auth@example.org>`,
	}
	for in, want := range ok {
		got, err := NormalizeFrom(in)
		if err != nil || got != want {
			t.Errorf("NormalizeFrom(%q) = %q, %v; want %q", in, got, err, want)
			continue
		}
		if err := CheckFrom(got); err != nil {
			t.Errorf("the normalised From %q fails CheckFrom: %v", got, err)
		}
		if _, err := BuildMIME(got, Message{To: "amy@example.org", Subject: "s", Text: "x"}); err != nil {
			t.Errorf("BuildMIME with %q: %v", got, err)
		}
	}
	for _, in := range []string{
		"", "\x01\x1b", "auth", "auth@example.org, eve@example.org",
		"Name: x <auth@example.org, eve@example.org>", "Name: x <auth\u202E@example.org>",
		"Name: x\u202E <auth@example.org>", "Name: x <auth@example.org>\r\nBcc: eve@example.org",
		"Name: x <auth@example.org> trailing", "Name: x <not an address>", "<auth@example.org>:",
		"Name: x <Other <auth@example.org>>", ": <auth@example.org",
		"=?UTF-8?q?a=E2=80=AEb?= <auth@example.org>", "=?UTF-8?B?0000?= <auth@example.org>", "\"a b\"@example.org",
		strings.Repeat("a", 250) + "@example.org", "x <" + strings.Repeat("a", 250) + "@example.org>",
	} {
		if got, err := NormalizeFrom(in); !errors.Is(err, ErrFromAddress) {
			t.Errorf("NormalizeFrom(%q) = %q, %v; want ErrFromAddress", in, got, err)
		}
	}
}
