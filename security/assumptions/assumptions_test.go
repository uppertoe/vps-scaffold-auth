package assumptions

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

// TestPageIsCurrent fails when the tables of docs/security-assumptions.md
// differ from the rows under docs/assumptions.
func TestPageIsCurrent(t *testing.T) {
	rows, err := Load(filepath.Join(root, Dir))
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile(filepath.Join(root, Page))
	if err != nil {
		t.Fatal(err)
	}
	want, err := Render(page, rows)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(page, want) {
		t.Errorf("%s is out of date: run go run ./cmd/assumptions (or scripts/regen.sh)", Page)
	}
}

// TestAssumptionRowsAreUnique holds each row to one declaration. A row's
// file is named by its ID, so two files cannot declare one row, provided
// that each file declares the row it is named for, which this checks. Each
// file must also be in the shape Format gives, so the files stay uniform.
func TestAssumptionRowsAreUnique(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(root, Dir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("found no assumption rows")
	}
	for _, path := range paths {
		name := filepath.Base(path)
		id, ok := strings.CutSuffix(name, ".md")
		if !ok || !IDPattern.MatchString(id) {
			t.Errorf("%s: every file in %s must be a row, named by its ID, such as G10.md", path, Dir)
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Parse(data)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if r.ID != id {
			t.Errorf("%s declares row %s; rename it %s.md or correct its heading", path, r.ID, r.ID)
		}
		if !bytes.Equal(data, Format(r)) {
			t.Errorf("%s is not in the usual shape; see any other row's file", path)
		}
	}
}

func TestParseAndRender(t *testing.T) {
	in := "# G7\n\n## Assumption\n\nA card reaches\nonly its app.\n\n## Enforced by\n\n`cardScope`\n\n## Proven by\n\n`TestCard`\n"
	r, err := Parse([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if r != (Row{"G7", "A card reaches only its app.", "`cardScope`", "`TestCard`"}) {
		t.Errorf("Parse = %+v", r)
	}
	for _, bad := range []string{
		"",
		"# X\n",
		"# G7\n\n## Assumption\n\na\n\n## Proven by\n\nb\n",
		"# G7\n\n## Assumption\n\na\n\n## Enforced by\n\nb\n",
		"# G7\n\n## Assumption\n\na | b\n\n## Enforced by\n\nb\n\n## Proven by\n\nc\n",
		"# G7\n\nstray\n\n## Assumption\n\na\n\n## Enforced by\n\nb\n\n## Proven by\n\nc\n",
		"# G7\n\n## Assumption\n\na\n\n## Enforced by\n\nb\n\n## Proven by\n\nc\n\n## Notes\n\nd\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("Parse(%q) accepted it", bad)
		}
	}

	rows := []Row{{"G10", "a", "b", "c"}, {"C2", "d", "e", "f"}, {"G9", "g", "h", "i"}, {"G9a", "j", "k", "l"}, {"C10", "m", "n", "o"}}
	Sort(rows)
	var ids []string
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	if got := strings.Join(ids, " "); got != "C2 C10 G9 G9a G10" {
		t.Errorf("Sort = %s", got)
	}
	page := "# P\n\n## The chain: Caddy, the gateway and the app\n\n" + tableHead + "| C1 | old |\n\nProse.\n\n## The gateway\n\n" + tableHead + "| G1 | old |\n| G2 | old |\n\n## End\n"
	got, err := Render([]byte(page), rows)
	if err != nil {
		t.Fatal(err)
	}
	want := "# P\n\n## The chain: Caddy, the gateway and the app\n\n" + tableHead + "| C2 | d | e | f |\n| C10 | m | n | o |\n\nProse.\n\n## The gateway\n\n" + tableHead +
		"| G9 | g | h | i |\n| G9a | j | k | l |\n| G10 | a | b | c |\n\n## End\n"
	if string(got) != want {
		t.Errorf("Render:\n%s\nwant:\n%s", got, want)
	}
	if _, err := Render([]byte(page), []Row{{"X1", "a", "b", "c"}}); err == nil {
		t.Error("Render accepted a row that belongs to no table")
	}

	// A conflict among a table's rows is resolved by rendering; one in the
	// prose is refused.
	conflicted := strings.Replace(page, "| G2 | old |\n", "<<<<<<< HEAD\n| G2 | old |\n=======\n| G3 | old |\n>>>>>>> other\n", 1)
	if got, err := Render([]byte(conflicted), rows); err != nil || string(got) != want {
		t.Errorf("Render of a conflict in a table = %q, %v", got, err)
	}
	inProse := strings.Replace(page, "Prose.\n", "<<<<<<< HEAD\nProse.\n=======\nOther prose.\n>>>>>>> other\n", 1)
	if _, err := Render([]byte(inProse), rows); err == nil {
		t.Error("Render accepted a conflict in the prose")
	}
}
