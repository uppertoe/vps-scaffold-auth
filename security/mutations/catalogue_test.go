package mutations

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/security/asvs"
)

const root = "../.."

// TestCatalogueMatchesTheSource holds the catalogue to the repository on
// every ordinary test run, without running any mutation: each entry is well
// formed, its snippet occurs exactly once in its file, its row and ASVS
// requirement exist, and each test it names is declared in its package. So a
// change that moves guarded code fails here, in the pull request that moved
// it, rather than only when cmd/secmutate next runs.
func TestCatalogueMatchesTheSource(t *testing.T) {
	ms, err := Load("catalogue.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) == 0 {
		t.Fatal("catalogue.yaml has no entries")
	}
	for _, p := range Check(ms) {
		t.Error(p)
	}

	doc, err := os.ReadFile(filepath.Join(root, "docs/security-assumptions.md"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(root, "security/asvs/register.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	entries, err := asvs.ParseRegister(f)
	if err != nil {
		t.Fatal(err)
	}
	inRegister := map[string]bool{}
	for _, e := range entries {
		inRegister[e.ID] = true
	}

	declared := map[string]map[string]bool{} // package dir -> test functions
	testsIn := func(pkg string) map[string]bool {
		if d, ok := declared[pkg]; ok {
			return d
		}
		d := map[string]bool{}
		files, _ := filepath.Glob(filepath.Join(root, pkg, "*_test.go"))
		for _, path := range files {
			af, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("%s: %v", path, err)
			}
			for _, decl := range af.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
					d[fn.Name.Name] = true
				}
			}
		}
		declared[pkg] = d
		return d
	}

	for _, m := range ms {
		if !regexp.MustCompile(`(?m)^\| ` + regexp.QuoteMeta(m.Row) + ` \|`).Match(doc) {
			t.Errorf("%s: row %s is not in docs/security-assumptions.md", m.ID, m.Row)
		}
		if !inRegister[m.ASVS] {
			t.Errorf("%s: %s is not in security/asvs/register.yaml", m.ID, m.ASVS)
		}
		src, err := os.ReadFile(filepath.Join(root, m.File))
		if err != nil {
			t.Errorf("%s: %v", m.ID, err)
			continue
		}
		if _, err := Apply(m, string(src)); err != nil {
			t.Error(err)
		}
		pkg := strings.TrimPrefix(m.Package, "./")
		if st, err := os.Stat(filepath.Join(root, pkg)); err != nil || !st.IsDir() {
			t.Errorf("%s: package %s is not a directory", m.ID, m.Package)
			continue
		}
		have := testsIn(pkg)
		for _, name := range m.Tests {
			if !have[name] {
				t.Errorf("%s: no test file in %s declares %s", m.ID, m.Package, name)
			}
		}
	}
}

func TestParseReadsTheFixedShape(t *testing.T) {
	const in = `# comment
- id: SM01
  control: "A code past its expiry is refused."
  row: G10
  asvs: V6.5.5
  file: internal/otp/otp.go
  package: ./internal/otp
  tests:
    - TestA
    - TestB
  find: |
    	if now.After(exp) {

    	}
  replace: |
    	if false {
`
	ms, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 {
		t.Fatalf("got %d entries", len(ms))
	}
	m := ms[0]
	if m.Control != "A code past its expiry is refused." || m.Row != "G10" || m.ASVS != "V6.5.5" ||
		m.File != "internal/otp/otp.go" || m.Package != "./internal/otp" || strings.Join(m.Tests, ",") != "TestA,TestB" {
		t.Errorf("fields: %+v", m)
	}
	if m.Find != "\tif now.After(exp) {\n\n\t}" {
		t.Errorf("find = %q", m.Find)
	}
	if m.Replace != "\tif false {" {
		t.Errorf("replace = %q", m.Replace)
	}
	if m.Run() != "^(TestA|TestB)$" {
		t.Errorf("run = %q", m.Run())
	}
	for _, bad := range []string{
		"  control: x\n",
		"- id: SM01\n  colour: red\n",
		"- id: SM01\n  find: x\n",
		"- id: SM01\n  tests: [TestA]\n",
	} {
		if _, err := Parse(strings.NewReader(bad)); err == nil {
			t.Errorf("Parse(%q) accepted it", bad)
		}
	}
}

func TestApplyRefusesAMissingOrRepeatedSnippet(t *testing.T) {
	m := Mutation{ID: "SM01", File: "x.go", Find: "a < b", Replace: "a <= b"}
	if got, err := Apply(m, "if a < b {}"); err != nil || got != "if a <= b {}" {
		t.Errorf("Apply = %q, %v", got, err)
	}
	if _, err := Apply(m, "if a > b {}"); err == nil {
		t.Error("Apply accepted a missing snippet")
	}
	if _, err := Apply(m, "a < b; a < b"); err == nil {
		t.Error("Apply accepted a repeated snippet")
	}
}
