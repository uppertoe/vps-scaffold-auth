//go:build !demo

package main

import (
	"context"
	"net"

	"github.com/uppertoe/vps-scaffold-auth/internal/email"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/server"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// buildIncomplete is nil in the standard build, which serves.
func buildIncomplete() error { return nil }

// startDemo starts nothing in the standard build.
func startDemo(_ context.Context, _ *config.Config, _ *server.Server, _ *store.SQLite, _ *restoreguard.Guard, publicLn net.Listener, _ chan<- error) (net.Listener, func(context.Context), error) {
	return publicLn, func(context.Context) {}, nil
}

// newSender builds the configured mail transport.
func newSender(cfg *config.Config, _ *store.SQLite) (email.Sender, error) {
	return email.New(email.Config{
		Backend:      cfg.EmailBackend,
		From:         cfg.EmailFrom,
		SMTPHost:     cfg.SMTPHost,
		SMTPPort:     cfg.SMTPPort,
		SMTPUsername: cfg.SMTPUsername,
		SMTPPassword: cfg.SMTPPassword,
		ResendAPIKey: cfg.ResendAPIKey,
	})
}

// checkSender is -check-config's check of the mail transport.
func checkSender(cfg *config.Config) error {
	_, err := email.New(email.Config{Backend: cfg.EmailBackend})
	return err
}
