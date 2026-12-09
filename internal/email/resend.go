package email

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ResendSender delivers mail via the Resend HTTP API (https://resend.com).
type ResendSender struct {
	APIKey string
	From   string
	// Client is optional; a sane default is used when nil.
	Client *http.Client
}

type resendRequest struct {
	From    string   `json:"from"`
	To      []string `json:"to"`
	Subject string   `json:"subject"`
	HTML    string   `json:"html"`
	Text    string   `json:"text"`
	// Headers carries custom headers (here only OTP-Token); omitted when empty.
	Headers map[string]string `json:"headers,omitempty"`
}

// Send delivers a single message.
func (s *ResendSender) Send(ctx context.Context, msg Message) error {
	if err := checkAddresses(s.From, msg.To); err != nil {
		return err
	}
	req0 := resendRequest{
		From:    s.From,
		To:      []string{msg.To},
		Subject: msg.Subject,
		HTML:    msg.HTML,
		Text:    msg.Text,
	}
	if v := OTPTokenHeader(msg); v != "" {
		req0.Headers = map[string]string{"OTP-Token": v}
	}
	payload, err := json.Marshal(req0)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.resend.com/emails", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.APIKey)
	req.Header.Set("Content-Type", "application/json")

	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("resend send: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("resend send: status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}
