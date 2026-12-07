//go:build !demo

package main

import (
	"context"
	"net"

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
