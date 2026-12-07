package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// runAfterRestore is -after-restore: the platform's restore script runs it
// once the database is back, in the gateway's own container and environment:
//
//	docker compose run --rm --no-deps auth -after-restore
//
// It marks the database, so the next start, or a running gateway's next
// check, treats it as restored whatever the guard directory holds. It takes
// no lock, so it works with the gateway stopped or running.
func runAfterRestore(stdout, stderr io.Writer) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 1
	}
	st, err := store.OpenSQLite(cfg.SQLitePath)
	if err != nil {
		fmt.Fprintln(stderr, "store:", err)
		return 1
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := st.MarkRestored(ctx); err != nil {
		fmt.Fprintln(stderr, "store:", err)
		return 1
	}
	fmt.Fprintf(stdout, restoreguard.MsgMarked+"\n", cfg.SQLitePath)
	return 0
}

// runCheckRevocations is -check-revocations, for a restore drill: it reads
// the guard directory and the database, never writing either, and prints
// counts and times only. It returns 1 when a restore is pending or a
// recorded removal does not hold.
func runCheckRevocations(stdout, stderr io.Writer) int {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 1
	}
	kr, err := secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious)
	if err != nil {
		fmt.Fprintln(stderr, "secrets:", err)
		return 1
	}
	r, err := restoreguard.Inspect(cfg.RestoreGuardDir, cfg.SQLitePath, kr.Open)
	if err != nil {
		fmt.Fprintln(stderr, "store:", err)
		return 1
	}
	for _, l := range r.Lines {
		fmt.Fprintln(stdout, l)
	}
	if !r.Holds {
		return 1
	}
	return 0
}

// cliGuard opens the restore guard for a command that changes an
// authenticator beside a running gateway: it reads the database's guard so
// that the removal is recorded with the current generation, names secrets
// as the gateway does, and never prunes the ledger the gateway appends to.
func cliGuard(ctx context.Context, cfg *config.Config, st *store.SQLite) (*restoreguard.Guard, error) {
	kr, err := secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious)
	if err != nil {
		return nil, err
	}
	g := restoreguard.Open(cfg.RestoreGuardDir, st, time.Now)
	if err := g.Problem(); err != nil && !*forceUnrecorded {
		return nil, fmt.Errorf("%w; the change was not made, since it could not be recorded outside the backups (-force-unrecorded makes it anyway)", err)
	}
	g.SetKeyring(kr.Seal, kr.Open)
	g.SetSecretID(restoreguard.SecretIDWith(kr.Open))
	return g, g.LoadRow(ctx)
}

// forceUnrecorded is -force-unrecorded.
var forceUnrecorded = new(bool)
