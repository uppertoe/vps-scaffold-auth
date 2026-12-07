// Package assumptions reads the security assumption rows, one file per row
// under docs/assumptions, and writes the tables of
// docs/security-assumptions.md from them. The page's prose is kept as
// written; only the rows of its two tables are generated, so a pull request
// adds or changes a row by adding or changing one file, and a conflict in the
// tables is resolved by running go run ./cmd/assumptions.
package assumptions

import (
	"bufio"
	"bytes"
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Dir and Page are the rows' directory and the page that shows them,
// relative to the module root.
const (
	Dir  = "docs/assumptions"
	Page = "docs/security-assumptions.md"
)

// Row is one assumption: what the chain relies on, what enforces it, and the
// test that proves it. Each field is Markdown on one line, as the table shows
// it.
type Row struct {
	ID         string
	Assumption string
	EnforcedBy string
	ProvenBy   string
}

// IDPattern is a row ID, such as C4, G10 or G26a. The letter names the table
// the row belongs to.
var IDPattern = regexp.MustCompile(`^([A-Z])([0-9]+)([a-z]?)$`)

// sections are the page's tables, by the letter their rows' IDs start with,
// each under its heading.
var sections = []struct{ prefix, heading string }{
	{"C", "## The chain: Caddy, the gateway and the app"},
	{"G", "## The gateway"},
}

const tableHead = "| | Assumption | Enforced by | Proven by |\n|---|---|---|---|\n"

// fields are the headings of a row's file, in order.
var fields = []string{"Assumption", "Enforced by", "Proven by"}

// Parse reads one row's file. The file is the row's ID as a level-one
// heading, then a level-two heading for each field in order, each followed by
// its text. A field's text may be wrapped over several lines, which are
// joined by single spaces; it may not be empty or hold a table cell's
// separator. Anything else is an error, so the files cannot drift into a
// shape the page cannot show.
func Parse(data []byte) (Row, error) {
	var r Row
	var vals [3][]string
	field := -1
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		switch {
		case n == 1:
			id, ok := strings.CutPrefix(line, "# ")
			if !ok || !IDPattern.MatchString(id) {
				return r, fmt.Errorf("line 1: must be the row's ID as a heading, such as # G10")
			}
			r.ID = id
		case strings.HasPrefix(line, "#"):
			want := field + 1
			if want >= len(fields) || line != "## "+fields[want] {
				if want < len(fields) {
					return r, fmt.Errorf("line %d: expected ## %s", n, fields[want])
				}
				return r, fmt.Errorf("line %d: unexpected heading %q", n, line)
			}
			field = want
		case strings.TrimSpace(line) == "":
		case field < 0:
			return r, fmt.Errorf("line %d: text before ## %s", n, fields[0])
		default:
			vals[field] = append(vals[field], strings.TrimSpace(line))
		}
	}
	if err := sc.Err(); err != nil {
		return r, err
	}
	if n == 0 {
		return r, fmt.Errorf("the file is empty")
	}
	for i, name := range fields {
		v := strings.Join(vals[i], " ")
		switch {
		case v == "":
			return r, fmt.Errorf("## %s is missing or empty", name)
		case strings.Contains(v, " | "):
			return r, fmt.Errorf("## %s holds \" | \", which would split the table's cell", name)
		}
		switch i {
		case 0:
			r.Assumption = v
		case 1:
			r.EnforcedBy = v
		case 2:
			r.ProvenBy = v
		}
	}
	return r, nil
}

// Format is the file that Parse reads as r.
func Format(r Row) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s\n", r.ID)
	for i, v := range []string{r.Assumption, r.EnforcedBy, r.ProvenBy} {
		fmt.Fprintf(&b, "\n## %s\n\n%s\n", fields[i], v)
	}
	return b.Bytes()
}

// Load reads every row in dir, in the order Sort gives. A file's name must
// be its row's ID followed by .md, so no two files can declare one row.
func Load(dir string) ([]Row, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.md"))
	if err != nil {
		return nil, err
	}
	var rows []Row
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		r, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if name := strings.TrimSuffix(filepath.Base(path), ".md"); name != r.ID {
			return nil, fmt.Errorf("%s: declares row %s; the file must be named %s.md", path, r.ID, r.ID)
		}
		rows = append(rows, r)
	}
	if len(rows) == 0 {
		return nil, fmt.Errorf("%s holds no rows", dir)
	}
	Sort(rows)
	return rows, nil
}

// Sort orders rows by their table, then by number, then by any letter after
// the number: C2 before C10, and G26 before G26a.
func Sort(rows []Row) {
	slices.SortFunc(rows, func(a, b Row) int {
		ma, mb := IDPattern.FindStringSubmatch(a.ID), IDPattern.FindStringSubmatch(b.ID)
		if ma == nil || mb == nil {
			return strings.Compare(a.ID, b.ID)
		}
		na, _ := strconv.Atoi(ma[2])
		nb, _ := strconv.Atoi(mb[2])
		return cmp.Or(cmp.Compare(sectionIndex(ma[1]), sectionIndex(mb[1])),
			strings.Compare(ma[1], mb[1]), cmp.Compare(na, nb), strings.Compare(ma[3], mb[3]))
	})
}

func sectionIndex(prefix string) int {
	for i, s := range sections {
		if s.prefix == prefix {
			return i
		}
	}
	return len(sections)
}

// Line is r as a row of the page's table.
func Line(r Row) string {
	return "| " + r.ID + " | " + r.Assumption + " | " + r.EnforcedBy + " | " + r.ProvenBy + " |"
}

// Render returns page with the rows of each table replaced by rows, in the
// order given. Each table is the first one after its section's heading; the
// heading and the table's own heading rows must be there. Every row must
// belong to one of the tables. Git's conflict markers among a table's rows
// are replaced with the rows, so a conflict in the tables is resolved by
// rendering; a marker anywhere else is an error, since the prose around the
// tables is written by hand.
func Render(page []byte, rows []Row) ([]byte, error) {
	bySection := map[string][]string{}
	for _, r := range rows {
		m := IDPattern.FindStringSubmatch(r.ID)
		if m == nil || sectionIndex(m[1]) == len(sections) {
			return nil, fmt.Errorf("row %s belongs to no table of %s", r.ID, Page)
		}
		bySection[m[1]] = append(bySection[m[1]], Line(r))
	}
	out := string(page)
	for _, s := range sections {
		start := strings.Index(out, "\n"+s.heading+"\n")
		if start < 0 {
			return nil, fmt.Errorf("%s has no heading %q", Page, s.heading)
		}
		head := strings.Index(out[start:], "\n"+tableHead)
		if head < 0 {
			return nil, fmt.Errorf("%s has no table under %q", Page, s.heading)
		}
		body := start + head + 1 + len(tableHead)
		end := body
		for end < len(out) && isTableLine(out[end:]) {
			nl := strings.IndexByte(out[end:], '\n')
			if nl < 0 {
				end = len(out)
				break
			}
			end += nl + 1
		}
		var b strings.Builder
		for _, l := range bySection[s.prefix] {
			b.WriteString(l + "\n")
		}
		out = out[:body] + b.String() + out[end:]
	}
	for _, line := range strings.Split(out, "\n") {
		if isConflictMarker(line) {
			return nil, fmt.Errorf("%s has a merge conflict outside its tables; resolve it by hand", Page)
		}
	}
	return []byte(out), nil
}

// isTableLine is whether s starts with a table row, or with a conflict
// marker among the rows.
func isTableLine(s string) bool {
	line, _, _ := strings.Cut(s, "\n")
	return strings.HasPrefix(line, "|") || isConflictMarker(line)
}

// isConflictMarker is whether line is one of the lines Git writes around a
// conflict.
func isConflictMarker(line string) bool {
	for _, m := range []string{"<<<<<<<", "|||||||", "=======", ">>>>>>>"} {
		if line == m || strings.HasPrefix(line, m+" ") {
			return true
		}
	}
	return false
}
