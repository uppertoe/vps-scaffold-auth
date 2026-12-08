//go:build !demo

// The standard build's own checks: its administrators and its mail
// transport, and the refusal of every demonstration setting. The
// demonstration build has its own (build_demo.go) and shares nothing else
// with this file.

package config

import (
	"fmt"
	"sort"
	"strings"
)

// Build names the build: "standard" here, "demo" in a demonstration build.
// The image's label org.backbar.gateway.build carries the same value, and
// -version prints it.
const Build = "standard"

// refuseBuildSettings refuses every setting whose name starts with DEMO_,
// set to anything, even empty: the standard build has no demonstration
// sign-in, so such a setting is a demonstration server's environment given
// to a standard image. Each is named, and no value is echoed.
func refuseBuildSettings(environ []string) error {
	var names []string
	for _, kv := range environ {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "DEMO_") {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Strings(names)
	return fmt.Errorf("%s: this is the standard build of the gateway, which has no demonstration sign-in, so it refuses every DEMO_ setting. Remove them from the environment, or run the demonstration image on a demonstration server",
		strings.Join(names, ", "))
}

// checkBuild makes the standard build's checks of the administrators and of
// the mail transport.
func (c *Config) checkBuild() error {
	if len(c.AdminEmails) == 0 {
		return fmt.Errorf("ADMIN_EMAILS must be set")
	}
	// Without TOTP the admin door asks for nothing more than the emailed
	// code, so anyone who can read an administrator's inbox holds the admin
	// pages. That is always refused.
	if len(c.AdminEmails) > 0 && !c.TOTPEnabled {
		return fmt.Errorf("TOTP_ENABLED is off, so an emailed code alone would open the admin pages for every address in ADMIN_EMAILS; " +
			"set TOTP_ENABLED=true, and TOTP_SETUP_CODE for the first administrator (openssl rand -hex 16)")
	}
	// Every alert for an operator goes to one ntfy topic. Without one an alert
	// would reach nobody, so a production gateway does not start. Under the
	// dev flag (COOKIE_INSECURE) each alert is logged at error level instead,
	// as the log mail backend is dev-only in the same way.
	if c.NtfyURL == "" && !c.CookieInsecure {
		return fmt.Errorf("NTFY_URL must be set: every alert for an operator (unusual sign-in code activity, a break-glass card used, a restore found, a group feed needing attention) is sent to that ntfy topic, and the gateway will not start with nowhere to send them. The server's deploy supplies it from the notify settings; NTFY_TOKEN is the token that publishes to it, if the topic needs one (or COOKIE_INSECURE=true for local dev)")
	}
	switch c.EmailBackend {
	case "log":
		// The log backend writes every OTP code to the process log (see
		// email/log.go) -- anyone with log-read access could mint a session.
		// It is dev/CI only, so refuse it unless the operator has also opted
		// into the insecure-cookie dev mode. This keeps the config fail-closed:
		// a production box (Secure cookies) that never set EMAIL_BACKEND, or set
		// it to log by mistake, will not boot leaking codes.
		if !c.CookieInsecure {
			return fmt.Errorf("EMAIL_BACKEND=log writes OTP codes to the process log and is dev-only; set EMAIL_BACKEND=smtp or resend for production (or COOKIE_INSECURE=true for local dev)")
		}
	case "smtp":
		if c.SMTPHost == "" || c.EmailFrom == "" {
			return fmt.Errorf("EMAIL_BACKEND=smtp requires SMTP_HOST and EMAIL_FROM")
		}
	case "resend":
		if c.ResendAPIKey == "" || c.EmailFrom == "" {
			return fmt.Errorf("EMAIL_BACKEND=resend requires RESEND_API_KEY and EMAIL_FROM")
		}
	default:
		return fmt.Errorf("EMAIL_BACKEND must be one of: log, smtp, resend (got %q)", c.EmailBackend)
	}
	return nil
}
