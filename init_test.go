//go:build !demo

package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/assertion"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

// runInitTest runs -init and returns its exit code, stdout and stderr.
func runInitTest(t *testing.T, path, profile string, terminal bool) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runInit(initOptions{path: path, profile: profile, stdout: &out, stderr: &errOut, stdoutIsTerminal: terminal})
	return code, out.String(), errOut.String()
}

// parseEnv reads an .env as Compose would for these files: KEY=value lines,
// with blank lines and comments skipped.
func parseEnv(t *testing.T, text string) (map[string]string, []string) {
	t.Helper()
	vals := map[string]string{}
	var order []string
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			t.Fatalf("line %q is not KEY=value", l)
		}
		if _, dup := vals[k]; dup {
			t.Fatalf("%s is set twice", k)
		}
		vals[k] = v
		order = append(order, k)
	}
	return vals, order
}

// Every setting in an example is one the configuration uses: changing it
// changes what config.Load returns, or makes it refuse. A setting that is
// only mentioned, or retired and ignored, leaves the result as it was.
func TestInitExamplesUseLiveSettings(t *testing.T) {
	const changed = "zz-changed-value"
	for _, profile := range initProfiles {
		t.Run(profile, func(t *testing.T) {
			checkEnv(t)
			env, _, err := fillExample(mustExample(t, profile))
			if err != nil {
				t.Fatal(err)
			}
			vals, order := parseEnv(t, env)
			for k, v := range vals {
				if v == "" {
					v = placeholders[k]
				}
				t.Setenv(k, v)
			}
			base, err := config.Load()
			if err != nil {
				t.Fatalf("the filled example does not load: %v", err)
			}
			for _, k := range order {
				was := os.Getenv(k)
				t.Setenv(k, changed)
				got, err := config.Load()
				if err == nil && reflect.DeepEqual(got, base) {
					t.Errorf("%s: config.Load ignores %s", profile, k)
				}
				t.Setenv(k, was)
			}
		})
	}
}

// placeholders are values for every setting an example leaves empty.
var placeholders = map[string]string{
	"DOMAIN":           "example.org",
	"AUTH_PUBLIC_URL":  "https://auth.example.org",
	"COOKIE_DOMAIN":    ".example.org",
	"DEFAULT_REDIRECT": "https://app.example.org",
	"ADMIN_EMAILS":     "admin@example.org",
	"EMAIL_FROM":       "Sign-in <auth@example.org>",
	"SMTP_HOST":        "smtp.example.org",
	"SMTP_USERNAME":    "auth",
	"SMTP_PASSWORD":    "a mail password",
	"BRAND_NAME":       "Example",
	"DISPLAY_TIMEZONE": "Europe/London",
	"NTFY_URL":         "https://ntfy.example.org/alerts",
}

var (
	hex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyLine = regexp.MustCompile(`^[A-Za-z0-9_-]{43} [A-Za-z0-9_-]{43}$`)
)

// secretsOf returns the generated values of an .env, checking each one's
// format and that no two are the same.
func secretsOf(t *testing.T, vals map[string]string) []string {
	t.Helper()
	var out []string
	seen := map[string]bool{}
	for _, k := range initGenerated {
		v := vals[k]
		if !hex64.MatchString(v) {
			t.Errorf("%s = %q is not 32 bytes in hex", k, v)
		}
		if b, _ := hex.DecodeString(v); len(b) != 32 {
			t.Errorf("%s decodes to %d bytes", k, len(b))
		}
		if seen[v] {
			t.Errorf("%s repeats another secret", k)
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

// Each profile's .env, with its placeholders filled in and the standalone
// compose's own settings added, passes -check-config, which also proves that
// signing-keys.pub lists the new key.
func TestInitPassesCheckConfig(t *testing.T) {
	for _, profile := range initProfiles {
		t.Run(profile, func(t *testing.T) {
			checkDir := checkEnv(t)
			dir := t.TempDir()
			path := filepath.Join(dir, ".env")
			code, out, errOut := runInitTest(t, path, profile, true)
			if code != 0 || errOut != "" {
				t.Fatalf("code %d, stderr %q", code, errOut)
			}
			text, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			vals, _ := parseEnv(t, string(text))
			secretsOf(t, vals)

			var empty []string
			for k, v := range vals {
				if v != "" {
					continue
				}
				empty = append(empty, k)
				fill, ok := placeholders[k]
				if !ok {
					t.Fatalf("%s is empty and the test has no value for it", k)
				}
				vals[k] = fill
			}
			for _, k := range empty {
				if !strings.Contains(out, k) {
					t.Errorf("the output does not list %s as a setting to fill in: %q", k, out)
				}
			}
			for k, v := range vals {
				t.Setenv(k, v)
			}
			// The settings the standalone compose gives the gateway itself.
			t.Setenv("APP_ROLES_FILE", filepath.Join(checkDir, "app-roles.tsv"))
			t.Setenv("SQLITE_PATH", filepath.Join(checkDir, "auth.db"))
			t.Setenv("AUTH_SIGNING_KEYS_FILE", filepath.Join(dir, signingKeysName))

			code, cout, cerr := runCheck(t)
			if code != 0 {
				t.Fatalf("-check-config: code %d, stdout %q, stderr %q", code, cout, cerr)
			}
			// No warning, a retired setting's included.
			if cerr != "" {
				t.Errorf("-check-config warned: %q", cerr)
			}
			if strings.Contains(cout, "AUTH_SIGNING_KEY is not set") {
				t.Errorf("the check found no signing key: %q", cout)
			}
		})
	}
}

// The generated settings are filled in place, the rest of the example is
// kept line for line, and the public line is the new key's.
func TestInitKeepsTheExample(t *testing.T) {
	for _, profile := range initProfiles {
		example, err := examples.ReadFile("deploy/standalone/examples/" + profile + ".env")
		if err != nil {
			t.Fatal(err)
		}
		env, line, err := fillExample(string(example))
		if err != nil {
			t.Fatal(err)
		}
		el, gl := strings.Split(string(example), "\n"), strings.Split(env, "\n")
		if len(el) != len(gl) {
			t.Fatalf("%s: %d lines became %d", profile, len(el), len(gl))
		}
		for i := range el {
			k, _, _ := strings.Cut(el[i], "=")
			gen := false
			for _, g := range initGenerated {
				gen = gen || el[i] == g+"="
			}
			if !gen && el[i] != gl[i] {
				t.Errorf("%s line %d: %q became %q", profile, i+1, el[i], gl[i])
			}
			if gen && !strings.HasPrefix(gl[i], k+"=") {
				t.Errorf("%s line %d: %q became %q", profile, i+1, el[i], gl[i])
			}
		}
		vals, _ := parseEnv(t, env)
		signer, err := assertion.NewSigner(mustHex(t, vals["AUTH_SIGNING_KEY"]), "https://auth.example.org")
		if err != nil {
			t.Fatal(err)
		}
		if want := assertion.KeyLine(signer.PublicKey()); line != want || !keyLine.MatchString(line) {
			t.Errorf("%s: the public line %q is not the key's, %q", profile, line, want)
		}
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Two runs never share a secret.
func TestInitSecretsAreNew(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		env, _, err := fillExample(mustExample(t, "personal"))
		if err != nil {
			t.Fatal(err)
		}
		vals, _ := parseEnv(t, env)
		for _, s := range secretsOf(t, vals) {
			if seen[s] {
				t.Fatalf("a secret repeated across runs")
			}
			seen[s] = true
		}
	}
}

func mustExample(t *testing.T, profile string) string {
	t.Helper()
	b, err := examples.ReadFile("deploy/standalone/examples/" + profile + ".env")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The file is written with mode 0600, and the public key set beside it is
// added to, not replaced.
func TestInitModeAndKeySet(t *testing.T) {
	dir := t.TempDir()
	pub := filepath.Join(dir, signingKeysName)
	header := "# The published keys.\n# No newline at the end"
	if err := os.WriteFile(pub, []byte(header), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, ".env")
	if code, _, errOut := runInitTest(t, path, "personal", false); code != 0 {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
	b, _ := os.ReadFile(pub)
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if !strings.HasPrefix(string(b), header+"\n") || len(lines) != 3 || !keyLine.MatchString(lines[2]) {
		t.Errorf("signing-keys.pub is %q", b)
	}
	if _, err := assertion.ReadKeySet(pub); err != nil {
		t.Errorf("the key set does not read: %v", err)
	}
}

// An existing file, or a link to one, is never overwritten, and a refused
// run adds no key to signing-keys.pub.
func TestInitRefusesToOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	const old = "SESSION_SECRET=keep me\n"
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.env")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling.env")
	if err := os.Symlink(filepath.Join(dir, "nothing"), dangling); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, link, dangling} {
		code, out, errOut := runInitTest(t, p, "personal", false)
		if code != 1 || out != "" || !strings.Contains(errOut, "already exists") {
			t.Errorf("%s: code %d, stdout %q, stderr %q", p, code, out, errOut)
		}
	}
	for _, p := range []string{path, target} {
		if b, _ := os.ReadFile(p); string(b) != old {
			t.Errorf("%s was changed to %q", p, b)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "nothing")); err == nil {
		t.Errorf("the dangling link's target was created")
	}
	if _, err := os.Stat(filepath.Join(dir, signingKeysName)); err == nil {
		t.Errorf("a refused run wrote signing-keys.pub")
	}
}

// No secret appears in what -init prints, on success or on refusal, and the
// output names the file and the settings left to fill in.
func TestInitPrintsNoSecret(t *testing.T) {
	var made []string
	real := newSecrets
	newSecrets = func() (map[string]string, string) {
		v, line := real()
		for _, k := range initGenerated {
			made = append(made, v[k])
		}
		return v, line
	}
	t.Cleanup(func() { newSecrets = real })
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	code, out, errOut := runInitTest(t, path, "organisation", false)
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	code2, out2, errOut2 := runInitTest(t, path, "organisation", false)
	if code2 != 1 {
		t.Fatalf("a second run: code %d", code2)
	}
	// A third run, refused for a terminal on stdout.
	code3, out3, errOut3 := runInitTest(t, "-", "organisation", true)
	if code3 != 1 {
		t.Fatalf("a run to a terminal: code %d", code3)
	}
	if len(made) == 0 {
		t.Fatal("no secret was made")
	}
	printed := out + errOut + out2 + errOut2 + out3 + errOut3
	// Every secret any run made, written or not. Any 8 characters of one
	// count, so a prefix or a slice is caught too.
	for _, v := range made {
		for i := 0; i+8 <= len(v); i++ {
			if strings.Contains(printed, v[i:i+8]) {
				t.Fatalf("the output holds part of a secret: %q", printed)
			}
		}
	}
	for _, want := range []string{path, "DOMAIN", "ADMIN_EMAILS", "SMTP_HOST", "EMAIL_FROM", "SMTP_PASSWORD", signingKeysName} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not name %s: %q", want, out)
		}
	}
}

// With the path -, stdout is exactly the .env when it is not a terminal, and
// stderr is the public line alone.
func TestInitToStdout(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	code, out, errOut := runInitTest(t, "-", "public", false)
	if code != 0 {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	if !strings.HasPrefix(out, "# Public:") || !strings.HasSuffix(out, "\n") {
		t.Errorf("stdout does not start as the example does: %q", out[:min(len(out), 40)])
	}
	vals, order := parseEnv(t, out)
	secretsOf(t, vals)
	// Every line of stdout is a line of the example, or one of its
	// generated settings filled in: nothing else is printed there.
	example := strings.Split(mustExample(t, "public"), "\n")
	got := strings.Split(out, "\n")
	if len(got) != len(example) {
		t.Fatalf("stdout has %d lines; the example has %d", len(got), len(example))
	}
	_, exampleOrder := parseEnv(t, mustExample(t, "public"))
	if strings.Join(order, ",") != strings.Join(exampleOrder, ",") {
		t.Errorf("the settings are %v, not the example's %v", order, exampleOrder)
	}
	pubLine, ok := strings.CutPrefix(errOut, "signing-keys.pub: ")
	if !ok || !strings.HasSuffix(pubLine, "\n") || strings.Count(errOut, "\n") != 1 {
		t.Fatalf("stderr is %q", errOut)
	}
	signer, err := assertion.NewSigner(mustHex(t, vals["AUTH_SIGNING_KEY"]), "https://auth.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSuffix(pubLine, "\n") != assertion.KeyLine(signer.PublicKey()) {
		t.Errorf("the public line %q is not the key's", pubLine)
	}
	for _, k := range initGenerated {
		if strings.Contains(errOut, vals[k]) {
			t.Errorf("stderr holds %s", k)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("-init - wrote files: %v", entries)
	}
}

// With the path - and a terminal on stdout, -init prints nothing there and
// refuses.
func TestInitRefusesATerminal(t *testing.T) {
	code, out, errOut := runInitTest(t, "-", "personal", true)
	if code != 1 || out != "" || !strings.Contains(errOut, "terminal") || !strings.Contains(errOut, "file path") {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// An unknown profile is refused before anything is written.
func TestInitUnknownProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	code, out, errOut := runInitTest(t, path, "nope", false)
	if code != 1 || out != "" || !strings.Contains(errOut, "personal, public, organisation") {
		t.Errorf("code %d, stdout %q, stderr %q", code, out, errOut)
	}
	if _, err := os.Stat(path); err == nil {
		t.Errorf("an unknown profile wrote %s", path)
	}
}

// A signing-keys.pub that is a symbolic link, a FIFO or a directory is
// refused with its path named, the link's target is left untouched, the
// refusal does not wait on the FIFO, and the .env is removed.
func TestInitRefusesAnOddKeySet(t *testing.T) {
	cases := []struct {
		name string
		make func(t *testing.T, dir, pub string)
		want string
	}{
		{"a symbolic link", func(t *testing.T, dir, pub string) {
			if err := os.WriteFile(filepath.Join(dir, "victim"), []byte("keep me\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "victim"), pub); err != nil {
				t.Fatal(err)
			}
		}, "symbolic link"},
		{"a dangling symbolic link", func(t *testing.T, dir, pub string) {
			if err := os.Symlink(filepath.Join(dir, "nothing"), pub); err != nil {
				t.Fatal(err)
			}
		}, "symbolic link"},
		{"a FIFO", func(t *testing.T, _, pub string) {
			if err := syscall.Mkfifo(pub, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		{"a directory", func(t *testing.T, _, pub string) {
			if err := os.Mkdir(pub, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			pub := filepath.Join(dir, signingKeysName)
			tc.make(t, dir, pub)
			path := filepath.Join(dir, ".env")
			type result struct {
				code        int
				out, errOut string
			}
			done := make(chan result, 1)
			go func() {
				code, out, errOut := runInitTest(t, path, "personal", false)
				done <- result{code, out, errOut}
			}()
			var r result
			select {
			case r = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("-init is still waiting on signing-keys.pub")
			}
			if r.code != 1 || r.out != "" || !strings.Contains(r.errOut, pub) || !strings.Contains(r.errOut, tc.want) {
				t.Errorf("code %d, stdout %q, stderr %q", r.code, r.out, r.errOut)
			}
			if _, err := os.Lstat(path); err == nil {
				t.Errorf("the .env remains after a refusal")
			}
			if b, err := os.ReadFile(filepath.Join(dir, "victim")); err == nil && string(b) != "keep me\n" {
				t.Errorf("the link's target was changed to %q", b)
			}
			if _, err := os.Lstat(filepath.Join(dir, "nothing")); err == nil {
				t.Errorf("the dangling link's target was created")
			}
		})
	}
}

// A write that fails part-way leaves signing-keys.pub as it was, so the set
// still reads, and the .env is removed. When the .env cannot be removed, the
// output says that it remains.
func TestInitCleansUpAFailedAppend(t *testing.T) {
	realWrite, realRemove := writeKeyLine, removeFile
	t.Cleanup(func() { writeKeyLine, removeFile = realWrite, realRemove })
	writeKeyLine = func(f *os.File, b []byte) (int, error) {
		n, _ := f.Write(b[:len(b)/2])
		return n, errors.New("disk full")
	}
	for _, removeFails := range []bool{false, true} {
		dir := t.TempDir()
		pub := filepath.Join(dir, signingKeysName)
		_, otherLine := assertion.Generate()
		old := "# The published keys.\n" + otherLine + "\n"
		if err := os.WriteFile(pub, []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
		removeFile = realRemove
		if removeFails {
			removeFile = func(string) error { return errors.New("permission denied") }
		}
		path := filepath.Join(dir, ".env")
		code, out, errOut := runInitTest(t, path, "personal", false)
		if code != 1 || out != "" || !strings.Contains(errOut, "disk full") {
			t.Errorf("remove fails %v: code %d, stdout %q, stderr %q", removeFails, code, out, errOut)
		}
		if b, _ := os.ReadFile(pub); string(b) != old {
			t.Errorf("remove fails %v: signing-keys.pub is %q, want %q", removeFails, b, old)
		}
		if _, err := assertion.ReadKeySet(pub); err != nil {
			t.Errorf("remove fails %v: the key set does not read: %v", removeFails, err)
		}
		_, statErr := os.Lstat(path)
		remains := strings.Contains(errOut, "has not been able to remove "+path+", so the file is still there")
		if removeFails != (statErr == nil) || removeFails != remains {
			t.Errorf("remove fails %v: the .env exists %v, stderr %q", removeFails, statErr == nil, errOut)
		}
	}
}

// isTerminal treats a character device as a terminal, a pseudo-terminal and
// /dev/null included, and a regular file or a pipe as not one.
func TestIsTerminal(t *testing.T) {
	for _, dev := range []string{"/dev/ptmx", "/dev/null"} {
		f, err := os.OpenFile(dev, os.O_RDWR, 0)
		if err != nil {
			t.Logf("%s: %v", dev, err)
			continue
		}
		if !isTerminal(f) {
			t.Errorf("%s is not treated as a terminal", dev)
		}
		f.Close()
	}
	f, err := os.CreateTemp(t.TempDir(), "plain")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for _, g := range []*os.File{f, w} {
		if isTerminal(g) {
			t.Errorf("%s is treated as a terminal", g.Name())
		}
	}
}
