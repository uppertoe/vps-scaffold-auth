// Package mutations holds the security mutation catalogue: for each security
// control, a small change to the source that breaks it, and the tests that
// must fail when it is broken. cmd/secmutate applies each mutation to a copy
// of the module and runs those tests; a mutation that no test notices is a
// gap in the tests. The catalogue is a directory, catalogue.d, with one
// entry per file; catalogue.d/README.md describes the format.
package mutations

import (
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Dir is the catalogue's directory, relative to the module root.
const Dir = "security/mutations/catalogue.d"

// Mutation is one entry of the catalogue.
type Mutation struct {
	ID      string
	Control string   // what the control guarantees, in one sentence
	Row     string   // the assumption row (docs/assumptions) the control serves
	ASVS    string   // the ASVS 5.0.0 requirement it serves
	File    string   // the Go file to change, relative to the module root
	Package string   // the package whose tests must fail, such as ./internal/otp
	Tests   []string // top-level test functions in Package; at least one must fail
	Tags    string   // the build tags the tests run under: empty, or demo
	Find    string   // the exact source to find, which must occur once in File
	Replace string   // what replaces it
	Source  string   // the catalogue file the entry is in
	Line    int      // where the entry starts in Source
}

// Run is the -run pattern that selects m's tests.
func (m Mutation) Run() string {
	return "^(" + strings.Join(m.Tests, "|") + ")$"
}

var (
	idPattern   = regexp.MustCompile(`^SM[0-9]{2,3}$`)
	rowPattern  = regexp.MustCompile(`^[CG][0-9]+[a-z]?$`)
	asvsPattern = regexp.MustCompile(`^V[0-9]+\.[0-9]+\.[0-9]+$`)
	testPattern = regexp.MustCompile(`^(Test|Fuzz)[A-Za-z0-9_]*$`)
)

// Parse reads one catalogue file. The file is a YAML list written in a fixed
// shape, and this reads exactly that shape: an entry starts with "- id:",
// then control, row and asvs (double-quoted or plain scalars on one line),
// file and package, tests (a list), and find and replace, each a literal
// block scalar ("|") whose lines are indented by four spaces. A block's
// value is its lines without that indentation, joined by newlines, with no
// final newline. Anything else is an error, so the file cannot drift into a
// form the runner does not understand.
func Parse(r io.Reader) ([]Mutation, error) {
	var out []Mutation
	var cur *Mutation
	var block *string // the block scalar being read, if any
	inTests := false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if block != nil {
			switch {
			case strings.HasPrefix(line, "    "):
				*block += strings.TrimPrefix(line, "    ") + "\n"
				continue
			case strings.TrimSpace(line) == "":
				*block += "\n"
				continue
			}
			*block = strings.TrimRight(*block, "\n")
			block = nil
		}
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "- id: "):
			out = append(out, Mutation{ID: strings.TrimPrefix(line, "- id: "), Line: n})
			cur = &out[len(out)-1]
			inTests = false
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("line %d: content before the first entry", n)
		}
		if inTests && strings.HasPrefix(line, "    - ") {
			cur.Tests = append(cur.Tests, strings.TrimPrefix(line, "    - "))
			continue
		}
		inTests = false
		key, val, ok := strings.Cut(line, ":")
		if !ok || !strings.HasPrefix(key, "  ") || strings.HasPrefix(key, "   ") {
			return nil, fmt.Errorf("line %d: unexpected %q", n, line)
		}
		key, val = strings.TrimPrefix(key, "  "), strings.TrimSpace(val)
		scalar := func() (string, error) {
			if strings.HasPrefix(val, `"`) {
				var s string
				if err := json.Unmarshal([]byte(val), &s); err != nil {
					return "", fmt.Errorf("line %d: %s must be one double-quoted string: %w", n, key, err)
				}
				return s, nil
			}
			return val, nil
		}
		var err error
		switch key {
		case "control":
			cur.Control, err = scalar()
		case "row":
			cur.Row, err = scalar()
		case "asvs":
			cur.ASVS, err = scalar()
		case "file":
			cur.File, err = scalar()
		case "package":
			cur.Package, err = scalar()
		case "tags":
			cur.Tags, err = scalar()
		case "tests":
			if val != "" {
				return nil, fmt.Errorf("line %d: tests must be a list on the lines below", n)
			}
			inTests = true
		case "find", "replace":
			if val != "|" {
				return nil, fmt.Errorf("line %d: %s must be a literal block (|)", n, key)
			}
			if key == "find" {
				block = &cur.Find
			} else {
				block = &cur.Replace
			}
		default:
			return nil, fmt.Errorf("line %d: unknown key %q", n, key)
		}
		if err != nil {
			return nil, err
		}
	}
	if block != nil {
		*block = strings.TrimRight(*block, "\n")
	}
	return out, sc.Err()
}

// Load reads the catalogue in dir, which holds one file per entry, each
// named by its entry's ID (SM01.yaml), and returns the entries in ID order.
// A file must hold exactly the entry it is named for, so no ID can be listed
// twice. Files that do not end in .yaml, such as the README, are left alone.
func Load(dir string) ([]Mutation, error) {
	if st, err := os.Stat(dir); err != nil {
		return nil, err
	} else if !st.IsDir() {
		return nil, fmt.Errorf("%s: the catalogue is a directory of entries", dir)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	var out []Mutation
	for _, file := range files {
		ms, err := loadFile(file)
		if err != nil {
			return nil, err
		}
		id := strings.TrimSuffix(filepath.Base(file), ".yaml")
		if len(ms) != 1 || ms[0].ID != id {
			return nil, fmt.Errorf("%s: must hold exactly one entry, %s", file, id)
		}
		out = append(out, ms[0])
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s holds no entries", dir)
	}
	slices.SortStableFunc(out, func(a, b Mutation) int { return cmp.Compare(idNumber(a.ID), idNumber(b.ID)) })
	return out, nil
}

// idNumber is the number in an ID such as SM07, or -1 for a malformed ID,
// which Check reports.
func idNumber(id string) int {
	if !idPattern.MatchString(id) {
		return -1
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(id, "SM"))
	return n
}

func loadFile(path string) ([]Mutation, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ms, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i := range ms {
		ms[i].Source = path
	}
	return ms, nil
}

// Check returns every problem with the catalogue's shape: a missing or
// malformed field, a duplicate ID, or a mutation that changes nothing. It
// does not look at the source; Apply does.
func Check(ms []Mutation) []string {
	var problems []string
	seen := map[string]bool{}
	for _, m := range ms {
		bad := func(format string, args ...any) {
			problems = append(problems, fmt.Sprintf("%s (%s:%d): ", m.ID, m.Source, m.Line)+fmt.Sprintf(format, args...))
		}
		if !idPattern.MatchString(m.ID) {
			bad("ID must look like SM01")
		}
		if seen[m.ID] {
			bad("listed twice")
		}
		seen[m.ID] = true
		if strings.TrimSpace(m.Control) == "" {
			bad("has no control")
		}
		if !rowPattern.MatchString(m.Row) {
			bad("row %q is not a row ID such as G10 or C4", m.Row)
		}
		if !asvsPattern.MatchString(m.ASVS) {
			bad("asvs %q is not an ASVS requirement ID such as V6.3.1", m.ASVS)
		}
		if !strings.HasSuffix(m.File, ".go") || strings.HasSuffix(m.File, "_test.go") || filepath.IsAbs(m.File) || strings.Contains(m.File, "..") {
			bad("file %q must be a non-test Go file inside the module", m.File)
		}
		if !strings.HasPrefix(m.Package, "./") || strings.Contains(m.Package, "...") {
			bad("package %q must be one package, such as ./internal/otp", m.Package)
		}
		if m.Tags != "" && m.Tags != "demo" {
			bad("tags %q must be empty or demo", m.Tags)
		}
		if len(m.Tests) == 0 {
			bad("names no test")
		}
		for _, t := range m.Tests {
			if !testPattern.MatchString(t) {
				bad("test %q is not a test function name", t)
			}
		}
		if m.Find == "" {
			bad("find is empty")
		}
		if m.Find == m.Replace {
			bad("replace is the same as find")
		}
	}
	return problems
}

// Apply returns src with m's mutation applied. It fails unless m.Find occurs
// exactly once in src, so an entry whose code has moved or changed is
// reported, never silently skipped.
func Apply(m Mutation, src string) (string, error) {
	switch n := strings.Count(src, m.Find); n {
	case 1:
		return strings.Replace(src, m.Find, m.Replace, 1), nil
	case 0:
		return "", fmt.Errorf("%s: the snippet to find is not in %s; the code has changed, so update the entry", m.ID, m.File)
	default:
		return "", fmt.Errorf("%s: the snippet to find occurs %d times in %s; make it longer so that it is unique", m.ID, n, m.File)
	}
}
