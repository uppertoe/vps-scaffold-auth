// Command vps-scaffold-auth is a minimal email-OTP forward_auth gateway. It
// sits behind Caddy: Caddy calls GET /verify on every request to a protected
// app, and this service grants (200 + identity headers) or redirects the user
// to a passwordless email-code login.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	// Embed the IANA timezone database so DISPLAY_TIMEZONE (time.LoadLocation)
	// works on the distroless/static image, which ships no /usr/share/zoneinfo.
	_ "time/tzdata"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/netsplit"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/server"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/totp"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "probe the local /healthz endpoint and exit")
	checkConfig := flag.Bool("check-config", false, "load and check the configuration as a start would, without listening, writing the database or sending mail, and exit")
	checkGuards := flag.String("check-guards", "", "check the Caddy catalogue at `file` (apps/auth/auth.caddy) against the guard contract its first line declares, print any difference, and exit; it needs no settings")
	totpEnroll := flag.String("totp-enroll", "", "provision a TOTP secret for an admin `email`, print the otpauth URL, and exit")
	totpRemove := flag.String("totp-remove", "", "remove the stored TOTP secret for an admin `email`, and exit")
	genSigningKey := flag.Bool("gen-signing-key", false, "print a new AUTH_SIGNING_KEY (hex) on the first line and its signing-keys.pub line on the second, and exit")
	genSigningKeyMLDSA87 := flag.Bool("gen-signing-key-ml-dsa-87", false, "print a new AUTH_SIGNING_KEY_ML_DSA_87 (hex) on the first line and its signing-keys-ml-dsa-87.pub line on the second, and exit")
	initPath := flag.String("init", "", "write a new .env at `path` from an example, with new secrets, and the public signing key to signing-keys.pub beside it, and exit; - writes the .env to stdout, which must not be a terminal")
	initProfile := flag.String("init-profile", "personal", "the example -init starts from: "+strings.Join(initProfiles, ", "))
	seedPath := flag.String("seed", "", "seed a lab or test deployment from the JSON `file`, with the gateway stopped and SEED_ALLOW=lab set, and exit")
	afterRestore := flag.Bool("after-restore", false, "mark the database as restored from a backup, so that the gateway signs everyone out at its next start (or within a minute if it is running), and exit; a restore script runs it after restoring the database")
	forceUnrecorded = flag.Bool("force-unrecorded", false, "with -totp-enroll or -totp-remove, make the change even when RESTORE_GUARD_DIR is set but cannot be used, so the change is not recorded outside the backups")
	checkRevocations := flag.Bool("check-revocations", false, "report, read-only, whether a restore is pending and whether the recorded removals hold in the database, and exit 1 if not")
	version := flag.Bool("version", false, "print the build (standard or demo) and the source revision, and exit")
	smokeSession := flag.Bool("smoke-session", false, "ask the running gateway, over loopback inside its container, for a two-minute session that every guard refuses, for the deploy check; print it as JSON and exit")
	flag.Parse()
	// The process log is JSON lines with times in UTC (internal/proclog).
	proclog.Setup(os.Stderr)
	// A command flag given an empty value must stop here, not fall through
	// to starting the gateway.
	if empty := emptyCommandFlags(flag.CommandLine); len(empty) > 0 {
		fmt.Fprintf(os.Stderr, "-%s needs a value\n", strings.Join(empty, ", -"))
		os.Exit(2)
	}

	if *initPath != "" {
		os.Exit(runInit(initOptions{path: *initPath, profile: *initProfile,
			stdout: os.Stdout, stderr: os.Stderr, stdoutIsTerminal: isTerminal(os.Stdout)}))
	}
	if *version {
		os.Exit(runVersion(os.Stdout))
	}
	if *healthcheck {
		os.Exit(runHealthcheck())
	}
	if *smokeSession {
		os.Exit(runSmokeSession(os.Getenv("LISTEN_ADDR"), os.Stdout, os.Stderr))
	}
	if *genSigningKey {
		os.Exit(runGenSigningKey(os.Stdout))
	}
	if *checkGuards != "" {
		os.Exit(runCheckGuards(*checkGuards, os.Stdout, os.Stderr))
	}
	if *genSigningKeyMLDSA87 {
		os.Exit(runGenSigningKeyMLDSA87(os.Stdout, os.Stderr))
	}
	if *checkConfig {
		os.Exit(runCheckConfig(os.Stdout, os.Stderr))
	}
	if *afterRestore {
		os.Exit(runAfterRestore(os.Stdout, os.Stderr))
	}
	if *checkRevocations {
		os.Exit(runCheckRevocations(os.Stdout, os.Stderr))
	}
	if *totpEnroll != "" {
		os.Exit(runTOTPEnroll(*totpEnroll))
	}
	if *totpRemove != "" {
		os.Exit(runTOTPRemove(*totpRemove))
	}
	if *seedPath != "" {
		os.Exit(runSeed(*seedPath, os.Getenv, os.Stderr))
	}
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	slog.Info("build", "build", config.Build)
	logCookieDomain(cfg)

	// One gateway process per database: sessions ended early, used passkey
	// challenges and the time of the last group change are held in memory and
	// written through, so a second process on the same database would not see
	// the first one's changes. The lock is released when the process exits.
	unlock, err := lockDatabase(cfg.SQLitePath)
	if err != nil {
		return err
	}
	defer unlock()

	st, err := store.OpenSQLite(cfg.SQLitePath)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer st.Close()
	slog.Info("store: schema", "schema", store.SchemaVersion)
	if err := buildIncomplete(); err != nil {
		return err
	}

	sender, err := email.New(email.Config{
		Backend:      cfg.EmailBackend,
		From:         cfg.EmailFrom,
		SMTPHost:     cfg.SMTPHost,
		SMTPPort:     cfg.SMTPPort,
		SMTPUsername: cfg.SMTPUsername,
		SMTPPassword: cfg.SMTPPassword,
		ResendAPIKey: cfg.ResendAPIKey,
	})
	if err != nil {
		return fmt.Errorf("email: %w", err)
	}

	// The restore guard (internal/restoreguard): the server is given the
	// store with every removal recorded outside the backups, and a restore
	// is answered before anything is served.
	guard := restoreguard.Open(cfg.RestoreGuardDir, st, time.Now)
	guard.Prune()
	// The ledger's lines are opened with both keys during a rotation, and
	// sealed again under the current key before the server's start retires
	// the previous one, so that no line becomes unreadable.
	keys, err := secretbox.NewKeyring(cfg.DataEncryptionKey, cfg.DataEncryptionKeyPrevious)
	if err != nil {
		return fmt.Errorf("secrets: %w", err)
	}
	guard.SetKeyring(keys.Seal, keys.Open)
	guard.ResealLedger(func(sealed string) (string, bool, error) {
		plain, which, err := keys.OpenWhich(sealed)
		return plain, which == secretbox.Current, err
	})
	srv, err := server.New(cfg, guard.Wrap(st), sender)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	if err := srv.GuardRestores(context.Background(), guard); err != nil {
		return fmt.Errorf("restore: %w", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		// Every gated request's headers, cookies included, reach /verify, so a
		// megabyte of headers per request (Go's default ceiling) is far more
		// than any browser sends and needlessly costly to parse.
		MaxHeaderBytes: 64 << 10,
		ErrorLog:       proclog.ErrorLog(),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv.StartFeeds(ctx)
	srv.StartReminders(ctx)
	srv.StartAccessReview(ctx)

	errCh := make(chan error, 8)
	srv.StartRestoreWatch(ctx, guard, func() { errCh <- errors.New("the database was replaced while the gateway was running") })
	// An orderly stop moves the generation on, so a backup taken since the
	// last minute's move is told apart from the database it was taken of.
	defer func() {
		if err := guard.Advance(context.Background()); err != nil && !errors.Is(err, restoreguard.ErrChanged) {
			slog.Error(restoreguard.LogWrite, "err", err)
		}
	}()
	// The members endpoint has its own listener, on a port Caddy never
	// proxies, so membership is never served through the public site. It
	// binds only to the gateway's addresses on the members networks, and the
	// public listener refuses connections arriving on those addresses, so an
	// app on its members network cannot reach the public listener past Caddy
	// (see internal/netsplit).
	publicLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	resolve := func(ctx context.Context, h string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	}
	publicLn, membersLns := splitMembers(ctx, cfg, publicLn, resolve, net.InterfaceAddrs, net.Listen)
	// A demonstration build's personas API (build_demo.go); nothing in the
	// standard build.
	publicLn, stopDemo, err := startDemo(ctx, cfg, srv, st, guard, publicLn, errCh)
	if err != nil {
		return fmt.Errorf("demonstration: %w", err)
	}
	defer stopDemo(context.Background())
	var membersServer *http.Server
	if len(membersLns) > 0 {
		membersServer = &http.Server{
			Addr:              cfg.MembersListenAddr,
			Handler:           srv.MembersHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          proclog.ErrorLog(),
		}
		for _, ln := range membersLns {
			go func(ln net.Listener) {
				slog.Info("members endpoint listening", "addr", ln.Addr().String(), "apps", len(cfg.MemberReaders))
				if err := membersServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					errCh <- fmt.Errorf("members endpoint: %w", err)
				}
			}(ln)
		}
	}
	go func() {
		slog.Info("listening", "addr", cfg.ListenAddr, "email_backend", cfg.EmailBackend, "totp", cfg.TOTPEnabled)
		if err := httpServer.Serve(publicLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	// The scan page's logos are drawn in the background once the listener
	// is open, so that drawing never holds up the start or /verify.
	srv.StartScanLogos(ctx)

	select {
	case err := <-errCh:
		srv.FlushRefusals()
		srv.FlushDecisions()
		return err
	case <-ctx.Done():
		slog.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if membersServer != nil {
			_ = membersServer.Shutdown(shutdownCtx)
		}
		err := httpServer.Shutdown(shutdownCtx)
		// Refusals left out of the log by its allowance are counted on the
		// way out, once no request can add to them.
		srv.FlushRefusals()
		srv.FlushDecisions()
		return err
	}
}

// logCookieDomain names, at the start and in -check-config, the domain the
// session cookie is sent to when COOKIE_DOMAIN is unset: every host under
// DOMAIN, whether or not it is behind the gateway's Caddy.
func logCookieDomain(cfg *config.Config) {
	if cfg.CookieDomainDefaulted {
		slog.Info("COOKIE_DOMAIN is not set, so the session cookie is sent to every host under this domain", "cookie_domain", cfg.CookieDomain)
	}
}

// runTOTPEnroll provisions an admin's TOTP secret from the command line, for
// emergencies only: administrators set up their own authenticators at the
// admin door with a setup code, or the first one with TOTP_SETUP_CODE
// (internal/server/totp_setup.go). Run it in the same container and
// environment as the server so it uses the same at-rest encryption key, e.g.
// `docker compose exec auth /app -totp-enroll you@example.com`. It prints the
// secret once; treat that output as sensitive.
func runTOTPEnroll(rawEmail string) int {
	emailAddr := strings.ToLower(strings.TrimSpace(rawEmail))
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	if !contains(cfg.AdminEmails, emailAddr) {
		fmt.Fprintf(os.Stderr, "warning: %q is not in ADMIN_EMAILS; the secret is stored but only takes effect once that address is an admin\n", emailAddr)
	}
	st, err := store.OpenSQLite(cfg.SQLitePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "store:", err)
		return 1
	}
	defer st.Close()
	box, err := secretbox.New(cfg.DataEncryptionKey)
	if err != nil {
		fmt.Fprintln(os.Stderr, "secretbox:", err)
		return 1
	}
	issuer := cfg.TOTPIssuer
	if issuer == "" {
		issuer = cfg.Domain
	}
	en, err := totp.Enroll(issuer, emailAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "totp:", err)
		return 1
	}
	sealed, err := box.Seal(en.Secret)
	if err != nil {
		fmt.Fprintln(os.Stderr, "seal:", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// A replaced authenticator is recorded outside the backups, as the admin
	// pages' changes are (internal/restoreguard).
	guard, err := cliGuard(ctx, cfg, st)
	if err != nil {
		fmt.Fprintln(os.Stderr, "restore guard:", err)
		return 1
	}
	if err := guard.RecordReplacedAuthenticator(ctx, st, emailAddr, func() error { return st.SetTOTPSecret(ctx, emailAddr, sealed) }); err != nil {
		fmt.Fprintln(os.Stderr, "store:", err)
		return 1
	}
	fmt.Printf("Provisioned TOTP for %s\n\n", emailAddr)
	fmt.Printf("  Setup key:    %s\n", en.Secret)
	fmt.Printf("  otpauth URL:  %s\n\n", en.URL)
	fmt.Println("Add this to the authenticator app, then sign in. Treat the above as a secret.")
	return 0
}

// runGenSigningKey is -gen-signing-key: it prints a new Ed25519 seed in hex,
// for AUTH_SIGNING_KEY in the server's sops secrets, and on the next line its
// public half as a line of the published key set (signing-keys.pub). It reads
// no configuration and uses neither the network nor the database, so a setup
// script can run it in a throwaway container:
//
//	docker run --rm IMAGE -gen-signing-key
//
// The first line is a secret.
func runGenSigningKey(w io.Writer) int {
	seed, line := assertion.Generate()
	fmt.Fprintln(w, seed)
	fmt.Fprintln(w, line)
	return 0
}

// runGenSigningKeyMLDSA87 is -gen-signing-key-ml-dsa-87: it prints a new
// ML-DSA-87 seed in hex, for AUTH_SIGNING_KEY_ML_DSA_87 in the server's sops
// secrets, and on the next line its public half as a line of the ML-DSA-87
// key file (signing-keys-ml-dsa-87.pub), about 3,500 characters long. Like
// -gen-signing-key, it reads no configuration. The first line is a secret.
func runGenSigningKeyMLDSA87(w, stderr io.Writer) int {
	seed, line, err := assertion.GenerateMLDSA87()
	if err != nil {
		fmt.Fprintln(stderr, "ML-DSA-87 key:", err)
		return 1
	}
	fmt.Fprintln(w, seed)
	fmt.Fprintln(w, line)
	return 0
}

// runTOTPRemove deletes an admin's stored TOTP secret. With TOTP enabled, that
// admin cannot sign in until re-provisioned.
func runTOTPRemove(rawEmail string) int {
	emailAddr := strings.ToLower(strings.TrimSpace(rawEmail))
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 1
	}
	st, err := store.OpenSQLite(cfg.SQLitePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "store:", err)
		return 1
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	guard, err := cliGuard(ctx, cfg, st)
	if err != nil {
		fmt.Fprintln(os.Stderr, "restore guard:", err)
		return 1
	}
	if err := guard.Wrap(st).DeleteTOTPSecret(ctx, emailAddr); err != nil {
		fmt.Fprintln(os.Stderr, "store:", err)
		return 1
	}
	fmt.Printf("Removed TOTP secret for %s (if one existed).\n", emailAddr)
	return 0
}

// contains reports whether s is in list (used for the admin-email check).
func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// runHealthcheck performs an internal GET /healthz. Used as the container
// healthcheck command so the scratch/distroless image needs no curl.
func runHealthcheck() int {
	url := localURL(os.Getenv("LISTEN_ADDR"), "/healthz")
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck: status", resp.StatusCode)
		return 1
	}
	return 0
}

// splitMembers keeps the members networks apart from the public listener (see
// internal/netsplit). It always resolves the members alias and wraps the
// public listener so that it refuses every connection arriving on the
// gateway's own addresses under that name, whatever the settings and whether
// or not any reader is usable. It then binds the members
// listener to those addresses, which answers an unknown token with 401.
//
// A failure is logged and the gateway runs without the members listener,
// refusing on whatever own addresses the alias did name: a gateway that will
// not start takes sign-in away from every app on the server.
func splitMembers(ctx context.Context, cfg *config.Config, publicLn net.Listener, resolve netsplit.Resolver, local netsplit.LocalAddrs,
	listen func(network, addr string) (net.Listener, error)) (net.Listener, []net.Listener) {
	if cfg.MembersAlias == "" {
		return publicLn, nil
	}
	// With neither setting, the lookup is a precaution and usually finds
	// nothing, so it is not allowed to hold up start-up for long.
	wait := 10 * time.Second
	if !cfg.MembersReadersSet {
		wait = 2 * time.Second
	}
	lookupCtx, cancel := context.WithTimeout(ctx, wait)
	own, err := netsplit.OwnAddrs(lookupCtx, cfg.MembersAlias, resolve, local)
	cancel()
	// An alias that names every one of the gateway's addresses names the one
	// Caddy reaches too (a gateway given the name auth-members on Caddy's
	// network, say).
	// Refusing there would refuse Caddy and take sign-in away from every
	// app, which is worse than a missing members endpoint, so this is never
	// fatal: the gateway logs it and runs without the split.
	if err == nil && namesEveryAddress(own, local) {
		slog.Error("members endpoint: the alias names every one of the gateway's addresses, including the one Caddy reaches, so the gateway neither refuses public connections on it nor starts the members listener. Give the gateway a name of its own on each members network, such as auth-members, that Caddy's network does not use.", "alias", cfg.MembersAlias)
		return publicLn, nil
	}
	if len(own) > 0 {
		publicLn = netsplit.Refusing(publicLn, netsplit.NewSet(own))
	}
	if err != nil {
		if !cfg.MembersReadersSet {
			// Neither setting is set: a gateway on no members network is
			// the normal case, and needs no log line.
			return publicLn, nil
		}
		slog.Error("members endpoint: the gateway runs without the members listener. Give the gateway the alias on each members network, then recreate it.", "err", err, "alias", cfg.MembersAlias)
		return publicLn, nil
	}
	if cfg.MembersListenAddr == "" {
		return publicLn, nil
	}
	_, port, _ := net.SplitHostPort(cfg.MembersListenAddr)
	var lns []net.Listener
	for _, a := range own {
		ln, err := listen("tcp", net.JoinHostPort(a.String(), port))
		if err != nil {
			for _, l := range lns {
				l.Close()
			}
			slog.Error("members endpoint: the gateway runs without the members listener", "err", err)
			return publicLn, nil
		}
		lns = append(lns, ln)
	}
	return publicLn, lns
}

// namesEveryAddress reports whether own holds every non-loopback address of
// this host's interfaces.
func namesEveryAddress(own []netip.Addr, local netsplit.LocalAddrs) bool {
	ifaces, err := local()
	if err != nil || len(own) == 0 {
		return false
	}
	mine := netsplit.NewSet(own)
	for _, a := range ifaces {
		var ip netip.Addr
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			ip = p.Addr().Unmap()
		} else if x, err := netip.ParseAddr(a.String()); err == nil {
			ip = x.Unmap()
		} else {
			continue
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			continue
		}
		if !mine[ip] {
			return false
		}
	}
	return true
}

// commandFlags are the flags that take a value and run a command instead of
// the gateway.
var commandFlags = []string{"check-guards", "init", "seed", "totp-enroll", "totp-remove"}

// emptyCommandFlags returns the command flags set on the command line with
// an empty value, such as -check-guards "", which the checks in main would
// otherwise read as not given.
func emptyCommandFlags(fs *flag.FlagSet) []string {
	var empty []string
	fs.Visit(func(f *flag.Flag) {
		if slices.Contains(commandFlags, f.Name) && strings.TrimSpace(f.Value.String()) == "" {
			empty = append(empty, f.Name)
		}
	})
	return empty
}
