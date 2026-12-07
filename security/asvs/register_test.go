package asvs

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/security/mutations"
)

// SourceSHA256 is the sha256 of requirements-5.0.0.json as downloaded from
// the OWASP ASVS v5.0.0_release (see README.md). The file is committed
// verbatim, and this holds it so.
const SourceSHA256 = "bcdbec214d70abcfad9284a31d4f9e5134305831d628aad3aa85d7e26626cb35"

var update = flag.Bool("update", false, "rewrite report.md from the register")

const root = "../.."

func load(t *testing.T) ([]Requirement, []Entry) {
	t.Helper()
	reqs, err := LoadRequirements("requirements-5.0.0.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open("register.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	entries, err := ParseRegister(f)
	if err != nil {
		t.Fatalf("register.yaml: %v", err)
	}
	return reqs, entries
}

func TestSourceIsTheOfficialRelease(t *testing.T) {
	data, err := os.ReadFile("requirements-5.0.0.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != SourceSHA256 {
		t.Errorf("requirements-5.0.0.json has sha256 %s, want %s: it must stay the file OWASP published", got, SourceSHA256)
	}
}

// TestRegisterAccountsForEveryRequirement holds the register to the ASVS
// source and to the repository: every requirement is listed once at its
// level with an allowed status and a note, and every test, file, function,
// row and document it names exists.
func TestRegisterAccountsForEveryRequirement(t *testing.T) {
	reqs, entries := load(t)
	if len(reqs) != 345 {
		t.Errorf("ASVS 5.0.0 has 345 requirements; read %d", len(reqs))
	}
	for _, p := range Check(reqs, entries, newRepo(t)) {
		t.Error(p)
	}
}

// TestReportIsCurrent fails when report.md differs from what the register
// gives, so the summary cannot drift. Run with -update to rewrite it.
func TestReportIsCurrent(t *testing.T) {
	reqs, entries := load(t)
	want := Report(reqs, entries, SourceSHA256)
	if *update {
		if err := os.WriteFile("report.md", []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile("report.md")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Error("report.md is out of date: run go test ./security/asvs -run TestReportIsCurrent -update")
	}
}

// The check itself refuses what it should.
func TestCheckRefuses(t *testing.T) {
	reqs := []Requirement{
		{ID: "V6.1.1", Level: 1, Chapter: "V6"},
		{ID: "V6.1.2", Level: 2, Chapter: "V6"},
		{ID: "V1.2.10", Level: 3, Chapter: "V1"},
	}
	repo := fakeRepo{tests: map[string]bool{"TestReal": true}, files: map[string]bool{"a.go": true}, funcs: map[string]bool{"a.go real": true}, rows: map[string]bool{"G1": true}}
	good := []Entry{
		{ID: "V6.1.1", Level: 1, Status: "automated", Evidence: []string{"test TestReal", "row G1", "mutation SM01"}, Note: "Checked."},
		{ID: "V6.1.2", Level: 2, Status: "reviewed", Evidence: []string{"code a.go real"}, Note: "Checked."},
		{ID: "V1.2.10", Level: 3, Status: "not-applicable", Note: OutsideTarget},
	}
	if p := Check(reqs, good, repo); len(p) != 0 {
		t.Fatalf("a good register was refused: %v", p)
	}
	cases := map[string]func([]Entry) []Entry{
		"a missing requirement":  func(e []Entry) []Entry { return e[1:] },
		"an unknown requirement": func(e []Entry) []Entry { return append(e, Entry{ID: "V99.1.1", Level: 1, Status: "fail", Note: "x"}) },
		"a wrong level":          func(e []Entry) []Entry { e[0].Level = 2; return e },
		"an unknown status":      func(e []Entry) []Entry { e[0].Status = "passed"; return e },
		"a missing test":         func(e []Entry) []Entry { e[0].Evidence = []string{"test TestGone"}; return e },
		"automated with no test": func(e []Entry) []Entry { e[0].Evidence = []string{"row G1"}; return e },
		"a missing file":         func(e []Entry) []Entry { e[1].Evidence = []string{"code b.go"}; return e },
		"a missing function":     func(e []Entry) []Entry { e[1].Evidence = []string{"code a.go gone"}; return e },
		"reviewed with no file":  func(e []Entry) []Entry { e[1].Evidence = nil; return e },
		"a missing row":          func(e []Entry) []Entry { e[0].Evidence = append(e[0].Evidence, "row G999"); return e },
		"an unknown kind":        func(e []Entry) []Entry { e[0].Evidence = append(e[0].Evidence, "link x"); return e },
		"a missing mutation":     func(e []Entry) []Entry { e[0].Evidence = append(e[0].Evidence, "mutation SM99"); return e },
		"another's mutation":     func(e []Entry) []Entry { e[1].Evidence = append(e[1].Evidence, "mutation SM01"); return e },
		"a fail with no note":    func(e []Entry) []Entry { e[1].Status, e[1].Note = "fail", " "; return e },
		"an excepted with no note": func(e []Entry) []Entry {
			e[1].Status, e[1].Note = "excepted", ""
			return e
		},
		"an outside entry marked as met": func(e []Entry) []Entry { e[2].Status = "reviewed"; return e },
		"an inside entry called outside": func(e []Entry) []Entry { e[1].Status, e[1].Note = "not-applicable", OutsideTarget; return e },
		"a listed twice":                 func(e []Entry) []Entry { return append(e, e[0]) },
	}
	for name, mutate := range cases {
		e := append([]Entry(nil), good...)
		for i := range e {
			e[i].Evidence = append([]string(nil), e[i].Evidence...)
		}
		if p := Check(reqs, mutate(e), repo); len(p) == 0 {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestParseRegisterRefusesOtherShapes(t *testing.T) {
	for name, src := range map[string]string{
		"an unknown key":    "- id: V1.1.1\n  level: 2\n  owner: me\n",
		"a folded note":     "- id: V1.1.1\n  note: >-\n    text\n",
		"an unquoted note":  "- id: V1.1.1\n  note: text\n",
		"content before it": "  level: 2\n",
	} {
		if _, err := ParseRegister(strings.NewReader(src)); err == nil {
			t.Errorf("%s was parsed", name)
		}
	}
}

// TestCryptoInventoryNamesEveryPackage is the discovery mechanism for
// ASVS V11.1.3: it finds every cryptographic package the gateway's Go code
// imports and fails unless security/policies/crypto-inventory.md names it.
func TestCryptoInventoryNamesEveryPackage(t *testing.T) {
	inv, err := os.ReadFile(filepath.Join(root, "security", "policies", "crypto-inventory.md"))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(p, "crypto/") || strings.HasPrefix(p, "golang.org/x/crypto") || strings.HasPrefix(p, "github.com/fxamacker/cbor") {
				found[p] = path
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("found no cryptographic imports, so the walk is broken")
	}
	for p, file := range found {
		if !strings.Contains(string(inv), "`"+p+"`") {
			t.Errorf("%s imports %s, which crypto-inventory.md does not name", file, p)
		}
	}
}

type fakeRepo struct{ tests, files, funcs, rows map[string]bool }

func (f fakeRepo) MutationRequirement(id string) (string, bool) {
	if id == "SM01" {
		return "V6.1.1", true
	}
	return "", false
}

func (f fakeRepo) TestExists(n string) bool      { return f.tests[n] }
func (f fakeRepo) FileExists(p string) bool      { return f.files[p] }
func (f fakeRepo) FuncDeclared(p, n string) bool { return f.funcs[p+" "+n] }
func (f fakeRepo) RowExists(id string) bool      { return f.rows[id] }

// repo reads the real repository from its root.
type repo struct {
	tests     map[string]bool
	rows      map[string]bool
	mutations map[string]string // catalogue ID -> ASVS requirement
	mu        sync.Mutex
	src       map[string]string
}

var testDecl = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)[A-Za-z0-9_]*)\(`)
var rowDecl = regexp.MustCompile(`(?m)^\| ([A-Z][0-9]+[a-z]?) \|`)

func newRepo(t *testing.T) *repo {
	t.Helper()
	r := &repo{tests: map[string]bool{}, rows: map[string]bool{}, mutations: map[string]string{}, src: map[string]string{}}
	ms, err := mutations.Load(filepath.Join(root, "security", "mutations", "catalogue.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		r.mutations[m.ID] = m.ASVS
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range testDecl.FindAllStringSubmatch(string(data), -1) {
			r.tests[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "docs", "security-assumptions.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range rowDecl.FindAllStringSubmatch(string(data), -1) {
		r.rows[m[1]] = true
	}
	return r
}

func (r *repo) TestExists(name string) bool { return r.tests[name] }
func (r *repo) RowExists(id string) bool    { return r.rows[id] }

func (r *repo) MutationRequirement(id string) (string, bool) {
	req, ok := r.mutations[id]
	return req, ok
}

func (r *repo) FileExists(path string) bool {
	if filepath.IsAbs(path) || strings.Contains(path, "..") {
		return false
	}
	st, err := os.Stat(filepath.Join(root, path))
	return err == nil && st.Mode().IsRegular()
}

func (r *repo) FuncDeclared(path, name string) bool {
	r.mu.Lock()
	src, ok := r.src[path]
	if !ok {
		data, _ := os.ReadFile(filepath.Join(root, path))
		src = string(data)
		r.src[path] = src
	}
	r.mu.Unlock()
	decl := regexp.MustCompile(`(?m)^func (\([^)]*\) )?` + regexp.QuoteMeta(name) + `[\[(]`)
	return decl.MatchString(src)
}
