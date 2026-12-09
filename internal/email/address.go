package email

import (
	"errors"
	"net/mail"
)

// An address is refused rather than cleaned. sanitizeHeader cleans a Subject,
// but a From or To that it would change is refused: the header would name one
// address while the SMTP envelope, which takes the raw value, named another,
// and a From of only control characters would be sent as an empty From.

// ErrFromAddress is returned for an EMAIL_FROM that is not exactly one clean
// address.
var ErrFromAddress = errors.New("email: the From address must be exactly one address, with no control or bidirectional characters")

// ErrToAddress is returned for a recipient that is not exactly one bare,
// clean address.
var ErrToAddress = errors.New("email: the To address must be exactly one bare address, with no control or bidirectional characters")

// cleanHeaderValue reports whether v is not empty and sanitizeHeader would
// leave it unchanged.
func cleanHeaderValue(v string) bool { return v != "" && sanitizeHeader(v) == v }

// CheckFrom accepts a From that is exactly one address, either bare or with a
// display name, which sanitizeHeader would leave unchanged. The configuration
// calls it for EMAIL_FROM when the gateway starts, and every send calls it
// again.
func CheckFrom(from string) error {
	if !cleanHeaderValue(from) {
		return ErrFromAddress
	}
	if _, err := mail.ParseAddress(from); err != nil {
		return ErrFromAddress
	}
	return nil
}

// checkTo accepts a To that is exactly one bare address, so that the To
// header and the SMTP RCPT name the same address.
func checkTo(to string) error {
	if !cleanHeaderValue(to) {
		return ErrToAddress
	}
	a, err := mail.ParseAddress(to)
	if err != nil || a.Address != to {
		return ErrToAddress
	}
	return nil
}

// checkAddresses is CheckFrom and checkTo together, as each transport calls
// them before it sends anything.
func checkAddresses(from, to string) error {
	if err := CheckFrom(from); err != nil {
		return err
	}
	return checkTo(to)
}
