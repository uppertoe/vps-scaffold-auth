package asvs

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// assuranceDocs are the pages whose citations TestAssuranceDocsCiteWhatExists
// holds to the repository, by their path from the repository's root.
var assuranceDocs = []string{
	"security/assurance-case.md",
	"security/app-identity-contract.md",
	"security/defaults.md",
}

var (
	// citedRow is an assumption row, such as C16 or G26a.
	citedRow = regexp.MustCompile(`\b([CG][0-9]+[a-z]?)\b`)
	// citedRequirement is an ASVS requirement, with the status quoted after
	// it when there is one: V6.3.3 (excepted).
	citedRequirement = regexp.MustCompile(`\b(V[0-9]+\.[0-9]+\.[0-9]+)\b(?: \(([a-z-]+)\))?`)
	// citedTest is a test or fuzz function named in backticks.
	citedTest = regexp.MustCompile("`((?:Test|Fuzz)[A-Za-z0-9_]+)`")
	// citedLink is a relative Markdown link, without its anchor.
	citedLink = regexp.MustCompile(`\]\(([^)#:\s]+)(?:#[^)]*)?\)`)
	// citedPath is a repository path in backticks.
	citedPath = regexp.MustCompile("`((?:internal|security|docs|deploy|scripts|e2e|design-docs|cmd|\\.github)/[A-Za-z0-9_./-]+)`")
)

// TestAssuranceDocsCiteWhatExists fails when the assurance case, the app
// identity contract or the defaults page cites an assumption row, an ASVS
// requirement, a test or a file that does not exist, or quotes an ASVS
// status that differs from the register, so the pages cannot fall behind
// the code unnoticed.
func TestAssuranceDocsCiteWhatExists(t *testing.T) {
	_, entries := load(t)
	status := map[string]string{}
	for _, e := range entries {
		status[e.ID] = e.Status
	}
	r := newRepo(t)
	for _, doc := range assuranceDocs {
		data, err := os.ReadFile(filepath.Join(root, doc))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range citationProblems(doc, string(data), status, r) {
			t.Error(p)
		}
	}
}

// citationProblems lists every citation in text, the page at doc, that does
// not hold.
func citationProblems(doc, text string, status map[string]string, r Repo) []string {
	var out []string
	for _, m := range citedRow.FindAllStringSubmatch(text, -1) {
		if !r.RowExists(m[1]) {
			out = append(out, doc+": row "+m[1]+" is not in docs/security-assumptions.md")
		}
	}
	for _, m := range citedRequirement.FindAllStringSubmatch(text, -1) {
		got, ok := status[m[1]]
		switch {
		case !ok:
			out = append(out, doc+": "+m[1]+" is not in the ASVS register")
		case m[2] != "" && m[2] != got:
			out = append(out, doc+": "+m[1]+" is quoted as "+m[2]+", but the register says "+got)
		}
	}
	for _, m := range citedTest.FindAllStringSubmatch(text, -1) {
		if !r.TestExists(m[1]) {
			out = append(out, doc+": no test declares "+m[1])
		}
	}
	dir := path.Dir(doc)
	for _, m := range citedLink.FindAllStringSubmatch(text, -1) {
		if strings.HasPrefix(m[1], "/") {
			continue
		}
		target := path.Clean(path.Join(dir, m[1]))
		if !pathExists(target) {
			out = append(out, doc+": the link to "+m[1]+" leads nowhere")
		}
	}
	for _, m := range citedPath.FindAllStringSubmatch(text, -1) {
		if !pathExists(m[1]) {
			out = append(out, doc+": "+m[1]+" does not exist")
		}
	}
	return out
}

// pathExists reports whether p, a path from the repository's root, is a
// file or a directory there.
func pathExists(p string) bool {
	if strings.HasPrefix(p, "..") || filepath.IsAbs(p) {
		return false
	}
	_, err := os.Stat(filepath.Join(root, filepath.FromSlash(p)))
	return err == nil
}

// The check refuses what it should.
func TestCitationProblemsRefuses(t *testing.T) {
	r := fakeRepo{tests: map[string]bool{"TestReal": true}, rows: map[string]bool{"C1": true}}
	status := map[string]string{"V1.1.1": "reviewed"}
	text := "C1 and G999; V1.1.1 (reviewed), V1.1.1 (excepted) and V9.9.9; `TestReal` and `TestGone`; " +
		"[here](register.yaml), [gone](nowhere.md), `security/asvs/register.go` and `internal/nowhere.go`."
	got := strings.Join(citationProblems("security/asvs/x.md", text, status, r), "\n")
	for _, want := range []string{
		"row G999", "V1.1.1 is quoted as excepted", "V9.9.9 is not in the ASVS register",
		"no test declares TestGone", "the link to nowhere.md", "internal/nowhere.go does not exist",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("problems do not mention %q:\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"row C1 ", "TestReal", "register.yaml", "register.go"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("problems mention %q, which exists:\n%s", unwanted, got)
		}
	}
}

// Each assumption row is declared once. Branches merged in parallel can each
// add or rewrite a row, and a merge that keeps both leaves two rows under one
// number, one of them stale.
func TestAssumptionRowsAreUnique(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(root, "docs", "security-assumptions.md"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, m := range rowDecl.FindAllStringSubmatch(string(data), -1) {
		seen[m[1]]++
	}
	if len(seen) == 0 {
		t.Fatal("found no assumption rows")
	}
	for id, n := range seen {
		if n > 1 {
			t.Errorf("docs/security-assumptions.md declares row %s %d times; keep the current one", id, n)
		}
	}
}
