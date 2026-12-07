//go:build demo

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/demo"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/netsplit"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/server"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// caddyCheckPending is true until the end-to-end check that Caddy's
// container cannot reach the personas listener (P14) runs in CI, from the
// demonstration stack the next step (the sign-in pages and the capture
// transport) brings. TestCaddyCannotReachThePersonasListener is skipped
// while it is set, and TestServingWaitsForTheCaddyCheck fails if
// buildIncomplete lets the gateway serve meanwhile.
const caddyCheckPending = false

// buildIncomplete is nil: the sign-in, the capture transport and the
// end-to-end check that Caddy cannot reach the personas listener
// (TestCaddyCannotReachThePersonasListener, run by scripts/e2e-demo.sh in
// CI) are all in place, so the demonstration gateway serves.
func buildIncomplete() error { return nil }

// newSender is the capture transport: mail goes only to the capture
// listener, and only for a live persona.
func newSender(cfg *config.Config, st *store.SQLite) (email.Sender, error) {
	if cfg.EmailBackend != "capture" {
		return nil, errors.New("EMAIL_BACKEND must be capture in the demonstration build")
	}
	return &demo.Capture{Addr: cfg.DemoCaptureSMTP, Live: func(ctx context.Context, address string) (string, bool, error) {
		_, ws, ok, err := st.DemoPersonaByAddress(ctx, address)
		return ws, ok, err
	}}, nil
}

// checkSender is -check-config's check of the mail transport.
func checkSender(cfg *config.Config) error {
	if cfg.EmailBackend != "capture" {
		return errors.New("EMAIL_BACKEND must be capture in the demonstration build")
	}
	return nil
}

// startDemo starts the personas API on its own listener, at the one address
// DEMO_PERSONAS_LISTEN names on the network shared with the Front desk, and
// the sweeper of expired workspaces. The public listener is returned
// refusing connections that arrive on that address, so the Front desk
// reaches the gateway's pages only through Caddy.
func startDemo(ctx context.Context, cfg *config.Config, srv *server.Server, st *store.SQLite, guard *restoreguard.Guard, publicLn net.Listener, errCh chan<- error) (net.Listener, func(context.Context), error) {
	p, err := srv.NewPersonas(st, guard)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("tcp", cfg.DemoPersonasListen)
	if err != nil {
		return nil, nil, fmt.Errorf("listen %s: %w", cfg.DemoPersonasListen, err)
	}
	ap, err := netip.ParseAddrPort(cfg.DemoPersonasListen)
	if err != nil {
		ln.Close()
		return nil, nil, err
	}
	hs := &http.Server{
		Handler:           p.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          proclog.ErrorLog(),
	}
	go func() {
		slog.Info("personas API listening", "addr", ln.Addr().String())
		if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("personas API: %w", err)
		}
	}()
	p.StartSweeper(ctx)
	stop := func(ctx context.Context) { hs.Shutdown(ctx) }
	return netsplit.Refusing(publicLn, netsplit.NewSet([]netip.Addr{ap.Addr()})), stop, nil
}
