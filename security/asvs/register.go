// Package asvs holds the gateway's OWASP ASVS 5.0.0 evidence register and
// checks it against the published requirements and the repository. The
// requirements file is read as data only. See README.md in this directory.
package asvs

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Statuses are the register's allowed statuses, in the order the report
// lists them.
var Statuses = []string{"automated", "reviewed", "excepted", "not-applicable", "fail", "unverified"}

// OutsideTarget is the note every requirement outside the target carries.
const OutsideTarget = "Outside target level."

// targetL3 are the chapters whose Level 3 requirements are in the target.
var targetL3 = map[string]bool{"V6": true, "V7": true, "V8": true, "V9": true, "V11": true, "V16": true}

// Requirement is one ASVS requirement.
type Requirement struct {
	ID          string
	Level       int
	Chapter     string // the chapter's short code, such as V6
	ChapterName string
	Description string
}

// InTarget is whether r is within the register's target: Level 2 and
// below in every chapter, and Level 3 in the chapters of targetL3.
func (r Requirement) InTarget() bool {
	return r.Level <= 2 || targetL3[r.Chapter]
}

// LoadRequirements reads the OWASP ASVS JSON release file, in its order.
func LoadRequirements(path string) ([]Requirement, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Version      string
		Requirements []struct {
			Shortcode, Name string
			Items           []struct {
				Shortcode string
				Items     []struct {
					Shortcode   string
					Description string
					L           string
				}
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if doc.Version != "5.0.0" {
		return nil, fmt.Errorf("%s: version %q, want 5.0.0", path, doc.Version)
	}
	var out []Requirement
	for _, c := range doc.Requirements {
		for _, s := range c.Items {
			for _, r := range s.Items {
				lvl, err := strconv.Atoi(r.L)
				if err != nil || lvl < 1 || lvl > 3 {
					return nil, fmt.Errorf("%s: %s has level %q", path, r.Shortcode, r.L)
				}
				out = append(out, Requirement{ID: r.Shortcode, Level: lvl, Chapter: c.Shortcode, ChapterName: c.Name, Description: r.Description})
			}
		}
	}
	return out, nil
}

// Entry is one requirement's entry in the register.
type Entry struct {
	ID       string
	Level    int
	Status   string
	Evidence []string
	Note     string
	Line     int // where the entry starts in the register
}

// ParseRegister reads register.yaml. The file is a YAML list written in a
// fixed shape, one key per line, and this reads exactly that shape: an
// entry starts with "- id:", then level, status, evidence (a list, or []
// when empty) and note, a double-quoted string. Anything else is an error,
// so the file cannot drift into a form this check does not understand.
func ParseRegister(r io.Reader) ([]Entry, error) {
	var out []Entry
	var cur *Entry
	inEvidence := false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "- id: "):
			out = append(out, Entry{ID: strings.TrimPrefix(line, "- id: "), Line: n})
			cur = &out[len(out)-1]
			inEvidence = false
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("line %d: content before the first entry", n)
		}
		switch {
		case inEvidence && strings.HasPrefix(line, "    - "):
			cur.Evidence = append(cur.Evidence, strings.TrimPrefix(line, "    - "))
		case strings.HasPrefix(line, "  level: "):
			v, err := strconv.Atoi(strings.TrimPrefix(line, "  level: "))
			if err != nil {
				return nil, fmt.Errorf("line %d: level: %w", n, err)
			}
			cur.Level = v
			inEvidence = false
		case strings.HasPrefix(line, "  status: "):
			cur.Status = strings.TrimPrefix(line, "  status: ")
			inEvidence = false
		case line == "  evidence:":
			inEvidence = true
		case line == "  evidence: []":
			inEvidence = false
		case strings.HasPrefix(line, "  note: "):
			v := strings.TrimPrefix(line, "  note: ")
			if err := json.Unmarshal([]byte(v), &cur.Note); err != nil {
				return nil, fmt.Errorf("line %d: note must be one double-quoted string: %w", n, err)
			}
			inEvidence = false
		default:
			return nil, fmt.Errorf("line %d: unexpected %q", n, line)
		}
	}
	return out, sc.Err()
}

// Repo answers what the register's evidence asks of the repository.
type Repo interface {
	// TestExists is whether a Go test or fuzz function of that name is
	// declared anywhere in the repository.
	TestExists(name string) bool
	// FileExists is whether path, relative to the repository's root, is a
	// file.
	FileExists(path string) bool
	// FuncDeclared is whether the Go file at path declares a function or
	// method of that name.
	FuncDeclared(path, name string) bool
	// RowExists is whether docs/security-assumptions.md has that row.
	RowExists(id string) bool
	// MutationRequirement is the ASVS requirement that entry id of the
	// security mutation catalogue (security/mutations/catalogue.yaml)
	// names; ok is false when the catalogue has no such entry.
	MutationRequirement(id string) (req string, ok bool)
}

// Check returns every problem with entries against reqs and repo. An empty
// result means the register accounts for every requirement and every piece
// of evidence it names exists.
func Check(reqs []Requirement, entries []Entry, repo Repo) []string {
	var problems []string
	bad := func(e Entry, format string, args ...any) {
		problems = append(problems, fmt.Sprintf("%s (line %d): ", e.ID, e.Line)+fmt.Sprintf(format, args...))
	}
	byID := map[string]Requirement{}
	for _, r := range reqs {
		byID[r.ID] = r
	}
	allowed := map[string]bool{}
	for _, s := range Statuses {
		allowed[s] = true
	}
	seen := map[string]bool{}
	for _, e := range entries {
		req, ok := byID[e.ID]
		if !ok {
			bad(e, "not an ASVS 5.0.0 requirement")
			continue
		}
		if seen[e.ID] {
			bad(e, "listed twice")
		}
		seen[e.ID] = true
		if e.Level != req.Level {
			bad(e, "level %d, but ASVS gives %d", e.Level, req.Level)
		}
		if !allowed[e.Status] {
			bad(e, "status %q is not one of %s", e.Status, strings.Join(Statuses, ", "))
		}
		if strings.TrimSpace(e.Note) == "" {
			bad(e, "has no note")
		}
		if !req.InTarget() && (e.Status != "not-applicable" || e.Note != OutsideTarget) {
			bad(e, "is outside the target, so must be not-applicable with the note %q", OutsideTarget)
		}
		if req.InTarget() && e.Note == OutsideTarget {
			bad(e, "is within the target, so cannot be outside target level")
		}
		var tests, code, docs int
		for _, ev := range e.Evidence {
			kind, rest, _ := strings.Cut(ev, " ")
			switch kind {
			case "test":
				tests++
				if !repo.TestExists(rest) {
					bad(e, "names test %s, which no file declares", rest)
				}
			case "code":
				code++
				path, fn, _ := strings.Cut(rest, " ")
				switch {
				case !repo.FileExists(path):
					bad(e, "names file %s, which does not exist", path)
				case fn != "" && !strings.HasSuffix(path, ".go"):
					bad(e, "names function %s in %s, which is not a Go file", fn, path)
				case fn != "" && !repo.FuncDeclared(path, fn):
					bad(e, "names function %s, which %s does not declare", fn, path)
				}
			case "row":
				if !repo.RowExists(rest) {
					bad(e, "names row %s, which docs/security-assumptions.md does not have", rest)
				}
			case "mutation":
				req, ok := repo.MutationRequirement(rest)
				switch {
				case !ok:
					bad(e, "names mutation %s, which security/mutations/catalogue.yaml does not have", rest)
				case req != e.ID:
					bad(e, "names mutation %s, which the catalogue lists under %s", rest, req)
				}
			case "doc":
				docs++
				if !repo.FileExists(rest) {
					bad(e, "names document %s, which does not exist", rest)
				}
			default:
				bad(e, "evidence %q is not test, code, row, mutation or doc", ev)
			}
		}
		if e.Status == "automated" && tests == 0 {
			bad(e, "is automated but names no test")
		}
		if e.Status == "reviewed" && code+tests+docs == 0 {
			bad(e, "is reviewed but names no file, document or test")
		}
	}
	for _, r := range reqs {
		if !seen[r.ID] {
			problems = append(problems, fmt.Sprintf("%s: missing from the register", r.ID))
		}
	}
	return problems
}

// Report renders report.md from reqs and entries.
func Report(reqs []Requirement, entries []Entry, sourceSHA256 string) string {
	byID := map[string]Entry{}
	for _, e := range entries {
		byID[e.ID] = e
	}
	var b strings.Builder
	w := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }
	w("# ASVS 5.0.0 register: summary\n\n")
	w("This file is generated from `register.yaml` by `go test ./security/asvs -run TestReportIsCurrent -update`.\n")
	w("Do not edit it by hand: the test fails when it differs from the register.\n\n")
	w("The register records what the evidence shows for each requirement. It is not a certification\n")
	w("and does not claim compliance. The statuses are counted separately and are not combined into a score.\n\n")
	w("The source is OWASP ASVS 5.0.0 (`requirements-5.0.0.json`, sha256 `%s`).\n", sourceSHA256)
	w("The target is Level 2 in every chapter and Level 3 in V6, V7, V8, V9, V11 and V16.\n\n")

	w("## Counts by status\n\n")
	all := map[string]int{}
	inTarget := map[string]int{}
	for _, r := range reqs {
		s := byID[r.ID].Status
		all[s]++
		if r.InTarget() {
			inTarget[s]++
		}
	}
	w("| Status | Within the target | All requirements |\n|---|---:|---:|\n")
	for _, s := range Statuses {
		w("| %s | %d | %d |\n", s, inTarget[s], all[s])
	}
	w("\nOf the %d requirements, %d are within the target. Every requirement outside it is not-applicable with the note \"%s\"\n\n",
		len(reqs), sum(inTarget), OutsideTarget)

	w("## Counts by chapter, within the target\n\n")
	w("| Chapter | %s |\n|---|%s\n", strings.Join(Statuses, " | "), strings.Repeat("---:|", len(Statuses)))
	var chapters []string
	names := map[string]string{}
	counts := map[string]map[string]int{}
	for _, r := range reqs {
		if counts[r.Chapter] == nil {
			counts[r.Chapter] = map[string]int{}
			chapters = append(chapters, r.Chapter)
			names[r.Chapter] = r.ChapterName
		}
		if r.InTarget() {
			counts[r.Chapter][byID[r.ID].Status]++
		}
	}
	for _, c := range chapters {
		row := make([]string, len(Statuses))
		for i, s := range Statuses {
			row[i] = strconv.Itoa(counts[c][s])
		}
		w("| %s %s | %s |\n", c, names[c], strings.Join(row, " | "))
	}

	for _, sec := range []struct{ status, heading, intro string }{
		{"fail", "Fails", "The gateway does not meet these requirements. Each note gives the reason and, where known, the smallest fix."},
		{"excepted", "Exceptions", "Each of these is a deliberate, documented deviation."},
		{"unverified", "Unverified", "The evidence for these is outside this repository or has not been reviewed."},
	} {
		w("\n## %s\n\n%s\n\n", sec.heading, sec.intro)
		w("| Requirement | Level | Reason |\n|---|---:|---|\n")
		n := 0
		for _, r := range reqs {
			e := byID[r.ID]
			if e.Status != sec.status {
				continue
			}
			n++
			w("| %s | %d | %s |\n", r.ID, r.Level, strings.ReplaceAll(e.Note, "|", "\\|"))
		}
		if n == 0 {
			w("| None | | |\n")
		}
	}
	return b.String()
}

func sum(m map[string]int) int {
	t := 0
	for _, v := range m {
		t += v
	}
	return t
}
