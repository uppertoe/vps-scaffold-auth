package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/server"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// seedAllowValue is the one value of SEED_ALLOW that lets -seed run.
const seedAllowValue = "lab"

// runSeed is -seed FILE: it seeds a lab or test deployment from a JSON file
// (server.SeedFile) with people, lists, domain groups, role grants and
// administrators' authenticator secrets, through the checks the admin pages
// make, and exits.
//
// It refuses unless SEED_ALLOW=lab is set (register row G80). Nothing else
// reads that setting and no example .env or -init profile writes it, so a
// production gateway's environment never carries it, and a lab keeps its
// production-like settings (TLS, Secure cookies, a real mail backend). It
// takes the database lock (lockDatabase) before it opens the database, so it
// refuses while a gateway is serving from the same database, and a gateway
// cannot start while it runs.
func runSeed(path string, getenv func(string) string, stderr io.Writer) int {
	if getenv("SEED_ALLOW") != seedAllowValue {
		fmt.Fprintf(stderr, "seed: refused: -seed is for a lab or test deployment only, and runs only with SEED_ALLOW=%s set\n", seedAllowValue)
		return 1
	}
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(stderr, "seed:", err)
		return 1
	}
	file, err := server.ParseSeedFile(f)
	f.Close()
	if err != nil {
		fmt.Fprintln(stderr, "seed:", err)
		return 1
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(stderr, "config:", err)
		return 1
	}
	unlock, err := lockDatabase(cfg.SQLitePath)
	if err != nil {
		fmt.Fprintln(stderr, "seed:", err)
		return 1
	}
	defer unlock()
	st, err := store.OpenSQLite(cfg.SQLitePath)
	if err != nil {
		fmt.Fprintln(stderr, "store:", err)
		return 1
	}
	defer st.Close()
	// The seed sends no email; the gateway's start-up checks run as they do
	// at any start, the key check among them.
	srv, err := server.New(cfg, st, noMail{})
	if err != nil {
		fmt.Fprintln(stderr, "server:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := srv.Seed(ctx, file)
	if err != nil {
		slog.Error("seed: stopped", "changes", res.Changes, "err", err)
		return 1
	}
	slog.Info("seed: done", "changes", res.Changes)
	return 0
}

// noMail is the seed's email sender: it sends nothing.
type noMail struct{}

func (noMail) Send(context.Context, email.Message) error { return nil }
