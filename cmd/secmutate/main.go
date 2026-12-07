// Command secmutate runs the security mutation catalogue
// (security/mutations/catalogue.d) and fails when a mutation survives.
//
// For each entry it changes one snippet of a security control in a copy of
// the module, runs the tests the entry names, and requires them to fail. The
// working tree is never changed: each worker has its own copy in a temporary
// directory, and restores the file after each mutation. Before any mutation,
// every entry's tests are run on the unchanged copy and must pass, each named
// test must actually run, and no entry's snippet may be missing or repeated.
//
// Run it from the module root:
//
//	go run ./cmd/secmutate [-only SM01,SM02] [-workers N] [-summary FILE]
//
// The exit status is 0 only when every mutation was killed. A survivor means
// the control can be broken without any test noticing; a mutation that does
// not compile is an error in the catalogue. Both fail the run.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/security/mutations"
)

func main() {
	catalogue := flag.String("catalogue", mutations.Dir, "the catalogue to run, a directory of entries")
	only := flag.String("only", "", "comma-separated IDs to run; all when empty")
	workers := flag.Int("workers", max(1, runtime.NumCPU()/2), "mutations run at once, each in its own copy of the module")
	timeout := flag.Duration("timeout", 4*time.Minute, "the go test -timeout for each run")
	summary := flag.String("summary", "", "also append the table to this file (such as $GITHUB_STEP_SUMMARY)")
	keep := flag.Bool("keep", false, "keep the temporary copies, for debugging")
	flag.Parse()
	if err := run(*catalogue, *only, *workers, *timeout, *summary, *keep); err != nil {
		fmt.Fprintln(os.Stderr, "secmutate:", err)
		os.Exit(1)
	}
}

// result is what happened to one mutation.
type result struct {
	m       mutations.Mutation
	outcome string // killed, SURVIVED or ERROR
	detail  string
	took    time.Duration
}

func run(cataloguePath, only string, workers int, timeout time.Duration, summary string, keep bool) error {
	if _, err := os.Stat("go.mod"); err != nil {
		return errors.New("run from the module root (no go.mod here)")
	}
	ms, err := mutations.Load(cataloguePath)
	if err != nil {
		return err
	}
	if problems := mutations.Check(ms); len(problems) > 0 {
		return fmt.Errorf("the catalogue is malformed:\n  %s", strings.Join(problems, "\n  "))
	}
	if only != "" {
		want := strings.Split(only, ",")
		ms = slices.DeleteFunc(ms, func(m mutations.Mutation) bool { return !slices.Contains(want, m.ID) })
		if len(ms) != len(want) {
			return fmt.Errorf("-only names %d IDs, but the catalogue has %d of them", len(want), len(ms))
		}
	}
	// Every snippet must be found once before anything is copied, so a
	// stale entry fails at once and by name.
	originals := map[string]string{}
	var stale []string
	for _, m := range ms {
		src, err := os.ReadFile(m.File)
		if err != nil {
			return fmt.Errorf("%s: %w", m.ID, err)
		}
		originals[m.File] = string(src)
		if _, err := mutations.Apply(m, string(src)); err != nil {
			stale = append(stale, err.Error())
		}
	}
	if len(stale) > 0 {
		return fmt.Errorf("the catalogue no longer matches the source:\n  %s", strings.Join(stale, "\n  "))
	}

	workers = max(1, min(workers, len(ms)))
	base, err := os.MkdirTemp("", "secmutate-")
	if err != nil {
		return err
	}
	if keep {
		fmt.Fprintln(os.Stderr, "secmutate: copies kept in", base)
	} else {
		defer os.RemoveAll(base)
	}
	copies := make(chan string, workers)
	for i := range workers {
		dir := filepath.Join(base, fmt.Sprintf("w%d", i))
		if err := copyModule(".", dir); err != nil {
			return err
		}
		copies <- dir
	}
	start := time.Now()

	// The baseline: each distinct set of tests passes on the unchanged
	// module, and each test it names runs and passes rather than skips.
	type key struct{ pkg, run, tags string }
	var keys []key
	byKey := map[key][]mutations.Mutation{}
	for _, m := range ms {
		k := key{m.Package, m.Run(), m.Tags}
		if _, ok := byKey[k]; !ok {
			keys = append(keys, k)
		}
		byKey[k] = append(byKey[k], m)
	}
	fmt.Fprintf(os.Stderr, "secmutate: baseline, %d test sets with %d workers\n", len(keys), workers)
	var mu sync.Mutex
	var baseProblems []string
	parallel(keys, copies, func(dir string, k key) {
		out, err := goTest(dir, k.pkg, k.run, k.tags, timeout)
		var problem string
		switch {
		case err != nil:
			problem = fmt.Sprintf("%s -run '%s' fails on the unchanged module:\n%s", k.pkg, k.run, tail(out, 30))
		default:
			for _, name := range byKey[k][0].Tests {
				if !regexp.MustCompile(`(?m)^--- PASS: ` + regexp.QuoteMeta(name) + ` `).MatchString(out) {
					problem = fmt.Sprintf("%s: %s did not run and pass on the unchanged module (missing or skipped)", k.pkg, name)
					break
				}
			}
		}
		if problem != "" {
			mu.Lock()
			baseProblems = append(baseProblems, problem)
			mu.Unlock()
		}
	})
	if len(baseProblems) > 0 {
		slices.Sort(baseProblems)
		return fmt.Errorf("the baseline failed, so no mutation can be judged:\n%s", strings.Join(baseProblems, "\n"))
	}
	fmt.Fprintf(os.Stderr, "secmutate: baseline passed in %s; running %d mutations\n", time.Since(start).Round(time.Second), len(ms))

	results := make([]result, len(ms))
	idx := make([]int, len(ms))
	for i := range idx {
		idx[i] = i
	}
	parallel(idx, copies, func(dir string, i int) {
		m := ms[i]
		t0 := time.Now()
		r := result{m: m}
		path := filepath.Join(dir, m.File)
		mutated, _ := mutations.Apply(m, originals[m.File])
		if err := os.WriteFile(path, []byte(mutated), 0o644); err != nil {
			r.outcome, r.detail = "ERROR", err.Error()
		} else {
			out, err := goTest(dir, m.Package, m.Run(), m.Tags, timeout)
			switch {
			case err == nil:
				r.outcome, r.detail = "SURVIVED", "the named tests still pass"
			case strings.Contains(out, "[build failed]") || strings.Contains(out, "[setup failed]"):
				r.outcome, r.detail = "ERROR", "the mutation does not compile:\n"+tail(out, 15)
			case strings.Contains(out, "panic: test timed out"):
				r.outcome, r.detail = "killed", "timed out"
			default:
				r.outcome, r.detail = "killed", firstFailure(out)
			}
		}
		if err := os.WriteFile(path, []byte(originals[m.File]), 0o644); err != nil {
			// The copy is now unreliable for every later mutation.
			panic(fmt.Sprintf("restoring %s: %v", path, err))
		}
		r.took = time.Since(t0)
		results[i] = r
		fmt.Fprintf(os.Stderr, "secmutate: %s %s (%s)\n", m.ID, r.outcome, r.took.Round(time.Second))
	})

	table := render(results, time.Since(start), workers)
	fmt.Print(table)
	if summary != "" {
		f, err := os.OpenFile(summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(table)
		if err := errors.Join(werr, f.Close()); err != nil {
			return err
		}
	}
	var failed []string
	for _, r := range results {
		if r.outcome != "killed" {
			failed = append(failed, fmt.Sprintf("%s %s: %s", r.m.ID, r.outcome, r.detail))
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d of %d mutations were not killed:\n%s", len(failed), len(results), strings.Join(failed, "\n"))
	}
	return nil
}

// parallel runs f on each item, each call holding one module copy.
func parallel[T any](items []T, copies chan string, f func(dir string, item T)) {
	var wg sync.WaitGroup
	for _, it := range items {
		dir := <-copies
		wg.Go(func() {
			defer func() { copies <- dir }()
			f(dir, it)
		})
	}
	wg.Wait()
}

// goTest runs the tests matching run in pkg inside dir, under the build
// tags given (empty for the standard build), verbosely and uncached. -trimpath keeps the build cache's keys free of the copy's path,
// so the copies share compiled packages with each other.
func goTest(dir, pkg, run, tags string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-trimpath", "-vet=off", "-v",
		"-tags", tags, "-timeout", timeout.String(), "-run", run, pkg)
	cmd.Dir = dir
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// firstFailure is the first failing test's name, as go test -v reports it.
func firstFailure(out string) string {
	if m := regexp.MustCompile(`(?m)^\s*--- FAIL: (\S+)`).FindStringSubmatch(out); m != nil {
		return m[1]
	}
	if strings.Contains(out, "panic:") {
		return "panicked"
	}
	return "failed"
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return "    " + strings.Join(lines, "\n    ")
}

func render(results []result, took time.Duration, workers int) string {
	var b strings.Builder
	killed := 0
	for _, r := range results {
		if r.outcome == "killed" {
			killed++
		}
	}
	fmt.Fprintf(&b, "\n## Security mutations\n\n%d of %d killed, in %s with %d workers.\n\n", killed, len(results), took.Round(time.Second), workers)
	b.WriteString("| ID | Control | Row | ASVS | Tests | Result | Time |\n|---|---|---|---|---|---|---:|\n")
	for _, r := range results {
		outcome := r.outcome
		if outcome == "killed" {
			outcome = "killed by " + r.detail
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | `%s` | %s | %ds |\n", r.m.ID, strings.ReplaceAll(r.m.Control, "|", "\\|"),
			r.m.Row, r.m.ASVS, r.m.Package, outcome, int(r.took.Seconds()))
	}
	return b.String()
}

// copyModule copies the module at src to dst, leaving out version control,
// editor state and local worktrees.
func copyModule(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		if d.IsDir() && (rel == ".git" || rel == ".claude" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o755)
		case d.Type()&fs.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case !d.Type().IsRegular():
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, cerr := io.Copy(out, in)
		return errors.Join(cerr, out.Close())
	})
}
