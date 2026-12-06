package main

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
)

// The starting configurations, which -init copies with new secrets. They are
// the files in deploy/standalone/examples, so the copy a person reads in the
// repository is the copy -init writes.
//
//go:embed deploy/standalone/examples/*.env
var examples embed.FS

// initProfiles are the names -init-profile accepts, in the order -h lists them.
var initProfiles = []string{"personal", "public", "organisation"}

// initGenerated are the settings -init fills in, each with a new value from
// crypto/rand. Every example holds each of them once, as an empty setting.
var initGenerated = []string{"SESSION_SECRET", "DATA_ENCRYPTION_KEY", "AUTH_SIGNING_KEY", "TOTP_SETUP_CODE"}

// signingKeysName is the published key set's file name beside the .env, which
// the standalone compose mounts at AUTH_SIGNING_KEYS_FILE.
const signingKeysName = "signing-keys.pub"

// initOptions are -init's inputs. stdoutIsTerminal says whether stdout is a
// terminal, which a test sets.
type initOptions struct {
	path, profile    string
	stdout, stderr   io.Writer
	stdoutIsTerminal bool
}

// isTerminal reports whether f is a character device, such as a terminal.
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// runInit is -init: it writes a new .env from an example, with new secrets,
// and the public half of the new signing key to signing-keys.pub beside it.
// It never prints a secret, never overwrites a file and touches neither the
// network nor the database.
//
// With the path "-", it writes the .env to stdout instead, and the public
// key's line to stderr as "signing-keys.pub: <kid> <x>", and prints nothing
// else. It refuses when stdout is a terminal, so a secret is never shown on
// screen.
func runInit(o initOptions) int {
	fail := func(format string, args ...any) int {
		fmt.Fprintf(o.stderr, format+"\n", args...)
		return 1
	}
	text, err := examples.ReadFile("deploy/standalone/examples/" + o.profile + ".env")
	if err != nil {
		return fail("The gateway has not written the settings, because %q is not a profile. Give -init-profile one of: %s.",
			o.profile, strings.Join(initProfiles, ", "))
	}
	env, line, err := fillExample(string(text))
	if err != nil {
		return fail("The gateway has not written the settings: %v", err)
	}

	if o.path == "-" {
		if o.stdoutIsTerminal {
			return fail("The gateway has not written the settings, because standard output is a terminal and the secrets would be shown on screen. " +
				"Give -init a file path, or send its output to a pipe or a file.")
		}
		if _, err := io.WriteString(o.stdout, env); err != nil {
			return fail("The gateway could not write the settings to standard output: %v", err)
		}
		fmt.Fprintf(o.stderr, "%s: %s\n", signingKeysName, line)
		return 0
	}

	// O_EXCL refuses any existing file, a symlink included, so -init never
	// overwrites a .env or writes through a link to another file.
	f, err := os.OpenFile(o.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fail("The gateway has not written %s, because the file already exists. Give a new path, or move the existing file first.", o.path)
	}
	if err != nil {
		return fail("The gateway could not create %s: %v", o.path, err)
	}
	_, werr := io.WriteString(f, env)
	if cerr := f.Chmod(0o600); werr == nil {
		werr = cerr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(o.path)
		return fail("The gateway could not write %s: %v", o.path, werr)
	}

	pub := filepath.Join(filepath.Dir(o.path), signingKeysName)
	if err := appendKeyLine(pub, line); err != nil {
		os.Remove(o.path)
		return fail("The gateway has not written %s, because it could not add the public signing key to %s: %v", o.path, pub, err)
	}

	fmt.Fprintf(o.stdout, "The gateway has written new settings to %s, with new secrets.\n", o.path)
	fmt.Fprintf(o.stdout, "The gateway has added the public signing key to %s.\n", pub)
	fmt.Fprintf(o.stdout, "Before the first start, fill in these settings in %s: %s.\n", o.path, strings.Join(emptySettings(env), ", "))
	return 0
}

// fillExample fills each generated setting of an example with a new value,
// and returns the .env and the public key's line for signing-keys.pub.
func fillExample(text string) (env, line string, err error) {
	values, line := newSecrets()
	lines := strings.SplitAfter(text, "\n")
	filled := map[string]int{}
	for i, l := range lines {
		for _, k := range initGenerated {
			if strings.TrimRight(l, "\n") == k+"=" {
				lines[i] = k + "=" + values[k] + "\n"
				filled[k]++
			}
		}
	}
	for _, k := range initGenerated {
		if filled[k] != 1 {
			return "", "", fmt.Errorf("the example holds %s= %d times, not once", k, filled[k])
		}
	}
	return strings.Join(lines, ""), line, nil
}

// newSecrets makes a value for each generated setting, and the signing key's
// public line. A test wraps it to learn the values it must never see printed.
var newSecrets = func() (map[string]string, string) {
	seed, line := assertion.Generate()
	return map[string]string{
		"SESSION_SECRET":      randomHex(32),
		"DATA_ENCRYPTION_KEY": randomHex(32),
		"AUTH_SIGNING_KEY":    seed,
		"TOTP_SETUP_CODE":     randomHex(32),
	}, line
}

// randomHex is n bytes from crypto/rand in hex. It draws again in the
// vanishing case that the value has fewer than 10 distinct characters, which
// the configuration refuses as low-entropy.
func randomHex(n int) string {
	b := make([]byte, n)
	for {
		rand.Read(b)
		s := hex.EncodeToString(b)
		seen := map[rune]bool{}
		for _, c := range s {
			seen[c] = true
		}
		if len(seen) >= 10 {
			return s
		}
	}
}

// emptySettings lists the settings of an .env that are set to nothing: the
// ones left to fill in.
func emptySettings(env string) []string {
	var out []string
	for _, l := range strings.Split(env, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && v == "" && !strings.HasPrefix(k, "#") {
			out = append(out, k)
		}
	}
	return out
}

// appendKeyLine adds line to the published key set at path, creating the
// file if it is missing. The set is public, so the file is readable by all.
func appendKeyLine(path, line string) error {
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if len(old) > 0 && !strings.HasSuffix(string(old), "\n") {
		line = "\n" + line
	}
	_, err = io.WriteString(f, line+"\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
