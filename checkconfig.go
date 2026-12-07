package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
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
// refusals and to open the stored secrets with the at-rest keys, read-only,
// and only when the file is there.
//
// A manifest line the parser would skip is a problem here, although a start
// only logs it: a skipped line leaves an app out or refuses its guards, which
// a deploy should not carry forward unnoticed. So is a manifest that declares
// an older guard contract than the gateway relies on, under
// GUARD_CONTRACT=enforce; under warn, the default in this release, it is a
// warning. A start only logs it, under either.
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
			guard, err := server.CheckManifest(path, strings.ToLower(os.Getenv("DOMAIN")), skipped)
			if err != nil {
				problem("server: %v", err)
			} else if guard != "" {
				// The check fails already, so the contract is reported
				// whatever GUARD_CONTRACT says.
				warn("%s", guard)
			}
		}
	} else {
		logCookieDomain(cfg)
		if _, err := email.New(email.Config{Backend: cfg.EmailBackend}); err != nil {
			problem("email: %v", err)
		}
		guard, serverErr := server.CheckConfig(cfg, skipped)
		switch {
		case serverErr != nil:
			problem("server: %v", serverErr)
		case guard != "":
			warn("%s; under GUARD_CONTRACT=enforce this check fails", guard)
		}
		if cfg.RestoreGuardDir == "" {
			fmt.Fprintln(stdout, restoreguard.MsgConfigNoDir)
		} else if err := restoreguard.CheckDir(cfg.RestoreGuardDir); err != nil {
			problem("RESTORE_GUARD_DIR: %v", err)
		}
		if len(cfg.SigningKey) == 0 {
			fmt.Fprintln(stdout, "AUTH_SIGNING_KEY is not set, so the gateway sends the apps no signed identity assertion (Remote-Assertion).")
		}
		// Said only when the key's checks passed: CheckConfig refuses an
		// ML-DSA-87 key that its key file does not list.
		if len(cfg.SigningKeyMLDSA87) > 0 && serverErr == nil {
			fmt.Fprintf(stdout, "AUTH_SIGNING_KEY_ML_DSA_87 is set, and %s lists its key, so the gateway also sends the apps the ML-DSA-87 assertion (Remote-Assertion-ML-DSA-87).\n", cfg.SigningKeysFileMLDSA87)
		}
		switch err := store.CheckSchema(cfg.SQLitePath); {
		case errors.Is(err, fs.ErrNotExist):
			fmt.Fprintf(stdout, "The database schema was not checked: there is no database at %s. A start creates one there.\n", cfg.SQLitePath)
		case err != nil:
			problem("store: %v", err)
		default:
			// The stored secrets against the at-rest keys, so that a
			// wrong key, or a rotation's state, is known before a start.
			if line, warnings, err := server.CheckSealed(cfg, time.Now()); err != nil {
				problem("%v", err)
			} else {
				fmt.Fprintln(stdout, line)
				for _, w := range warnings {
					warn("%s", w)
				}
			}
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
