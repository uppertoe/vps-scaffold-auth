// Command softpasskey adds a passkey to a running gateway, or signs in with
// one, over HTTP, with the software authenticator in passkey/softauthn. It is
// for labs and tests, keeps its private key in a file in the clear, and is not
// part of the gateway image.
//
//	softpasskey register -origin https://auth.example.org -cookie NAME=VALUE -credential cred.json [-computer]
//	softpasskey login -origin https://auth.example.org -credential cred.json [-rd https://app.example.org/]
//
// register opens Your passkeys with a session that signed in within the last
// 15 minutes (the cookie from a browser, or from a sign-in by code), adds a
// passkey there and writes it to the credential file. An administrator whose
// sign-in is older passes /passkeys/confirm first. login opens the sign-in
// page, signs in with the passkey in the credential file, and prints the
// cookies the gateway set, one name=value a line, the session among them.
//
// -cookie puts the session on the command line, where other users of the
// machine can read it in ps and the shell keeps it in its history; use it on
// a lab machine only, and end the session afterwards. An http:// origin
// sends the session and the ceremony unencrypted, and is for a lab on the
// same machine only.
//
// -ca names a PEM file of root certificates to trust, for a lab whose TLS
// certificate comes from its own authority.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/passkey/softauthn"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], nil, os.Stdout, os.Stderr))
}

// run is the command; client, when not nil, replaces the one it would make
// (a test's, which reaches an httptest gateway).
func run(ctx context.Context, args []string, client *http.Client, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "register" && args[0] != "login") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	verb := args[0]
	fs := flag.NewFlagSet("softpasskey "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }
	origin := fs.String("origin", "", "the gateway's origin, AUTH_PUBLIC_URL")
	credPath := fs.String("credential", "", "the credential `file`: written by register, read by login")
	cookie := fs.String("cookie", "", "register: the session cookie, as name=value")
	computer := fs.Bool("computer", false, "register: add a computer's passkey, as Windows Hello does, instead of a phone's")
	rd := fs.String("rd", "", "login: where the sign-in leads; the gateway's default when empty")
	ca := fs.String("ca", "", "a PEM `file` of root certificates to trust")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *origin == "" || *credPath == "" {
		fmt.Fprintln(stderr, "softpasskey: -origin and -credential are required")
		return 2
	}
	if client == nil {
		c, err := newClient(*ca)
		if err != nil {
			fmt.Fprintln(stderr, "softpasskey:", err)
			return 1
		}
		client = c
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	g := &softauthn.Gateway{Origin: *origin, Client: client}
	var err error
	if verb == "register" {
		err = register(ctx, g, *cookie, *credPath, *computer)
	} else {
		err = login(ctx, g, *credPath, *rd, stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "softpasskey:", err)
		return 1
	}
	return 0
}

const usage = `usage:
  softpasskey register -origin URL -cookie NAME=VALUE -credential FILE [-computer] [-ca FILE]
  softpasskey login -origin URL -credential FILE [-rd URL] [-ca FILE]

-cookie puts the session on the command line, where ps shows it and the
shell keeps it in its history: use it on a lab machine only.
An http:// origin is for a local lab only; anywhere else, use https://.
`

func newClient(caFile string) (*http.Client, error) {
	c := softauthn.NewClient()
	c.Timeout = 15 * time.Second
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		c.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	return c, nil
}

func register(ctx context.Context, g *softauthn.Gateway, cookie, path string, computer bool) error {
	if cookie == "" {
		return errors.New("register needs -cookie")
	}
	if err := g.SetCookie(cookie); err != nil {
		return err
	}
	// The file is made first, exclusively, so a passkey is never registered
	// that could not then be kept.
	if err := softauthn.Reserve(path); err != nil {
		return fmt.Errorf("the credential file: %w", err)
	}
	a := softauthn.New()
	if computer {
		a = softauthn.NewComputer()
		g.UserAgent = softauthn.ComputerUserAgent
	}
	rpID, err := g.RegisterHere(ctx, a, computer)
	if err != nil {
		os.Remove(path)
		return err
	}
	cred, err := a.Credential(rpID, g.Origin)
	if err == nil {
		err = cred.Save(path)
	}
	if err != nil {
		return fmt.Errorf("the passkey has been added to the gateway, but its key could not be saved to %s, so it cannot be used: %w; remove it on Your passkeys", path, err)
	}
	return nil
}

func login(ctx context.Context, g *softauthn.Gateway, path, rd string, stdout io.Writer) error {
	cred, err := softauthn.LoadCredential(path)
	if err != nil {
		return err
	}
	a, err := cred.Authenticator()
	if err != nil {
		return err
	}
	g.RPID = cred.RPID
	if a.Attachment == "platform" && len(a.Transports) == 1 && a.Transports[0] == "internal" {
		g.UserAgent = softauthn.ComputerUserAgent
	}
	cookies, err := g.SignIn(ctx, a, rd)
	if err != nil {
		return err
	}
	// A counting authenticator's counter has moved on; keep it.
	if a.Counter != cred.Counter {
		cred.Counter = a.Counter
		if err := cred.Save(path); err != nil {
			return err
		}
	}
	for _, c := range cookies {
		if c.MaxAge >= 0 && c.Value != "" {
			fmt.Fprintf(stdout, "%s=%s\n", c.Name, c.Value)
		}
	}
	return nil
}
