package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/server"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// runCheckConfig is -check-config: it loads and checks the configuration as
// run does before it serves, so that a deploy can refuse a setting that would
// stop the gateway before it recreates the container. It prints each problem
// and returns 1, or prints "configuration OK" and returns 0.
//
// It never listens, takes the database lock, sends mail, or opens the
// database for writing. It reads the database only to make the schema
// refusals, read-only, and only when the file is there.
//
// A manifest line the parser would skip is a problem here, although a start
// only logs it: a skipped line leaves an app out or refuses its guards, which
// a deploy should not carry forward unnoticed.
func runCheckConfig(stdout, stderr io.Writer) int {
	var problems []string
	problem := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	skipped := func(format string, args ...any) {
		problem("APP_ROLES_FILE: the gateway would skip this: "+format, args...)
	}
	warn := func(format string, args ...any) {
		fmt.Fprintf(stderr, "warning: "+format+"\n", args...)
	}

	cfg, err := config.LoadLogging(warn)
	if err != nil {
		problem("config: %v", err)
		// config.Load stops at its first problem. The manifest is read on
		// its own, so that its problems are listed as well.
		if path := strings.TrimSpace(os.Getenv("APP_ROLES_FILE")); path != "" {
			if err := server.CheckManifest(path, strings.ToLower(os.Getenv("DOMAIN")), skipped); err != nil {
				problem("server: %v", err)
			}
		}
	} else {
		if len(cfg.DataEncryptionKey) == 0 {
			warn("DATA_ENCRYPTION_KEY is not set, so the at-rest key is derived from SESSION_SECRET; set a dedicated key with openssl rand -hex 32")
		}
		if _, err := email.New(email.Config{Backend: cfg.EmailBackend}); err != nil {
			problem("email: %v", err)
		}
		if err := server.CheckConfig(cfg, skipped); err != nil {
			problem("server: %v", err)
		}
		switch err := store.CheckSchema(cfg.SQLitePath); {
		case errors.Is(err, fs.ErrNotExist):
			fmt.Fprintf(stdout, "The database schema was not checked: there is no database at %s. A start creates one there.\n", cfg.SQLitePath)
		case err != nil:
			problem("store: %v", err)
		}
	}

	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, "problem:", p)
		}
		fmt.Fprintf(stderr, "The gateway's configuration has %d %s.\n", len(problems), map[bool]string{true: "problem", false: "problems"}[len(problems) == 1])
		return 1
	}
	fmt.Fprintln(stdout, "configuration OK")
	return 0
}
