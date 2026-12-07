// Command assumptions writes the tables of docs/security-assumptions.md from
// the rows under docs/assumptions, one file per row. The page's prose is
// edited by hand; its tables are not.
//
// Run it from the module root:
//
//	go run ./cmd/assumptions          rewrite the tables
//	go run ./cmd/assumptions -check   fail if the tables are stale
//
// CI runs -check. A merge conflict in the tables is resolved by taking
// either side and running this, or scripts/regen.sh.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/uppertoe/vps-scaffold-auth/security/assumptions"
)

func main() {
	check := flag.Bool("check", false, "fail if the page's tables differ from the rows, without writing")
	flag.Parse()
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, "assumptions:", err)
		os.Exit(1)
	}
}

func run(check bool) error {
	if _, err := os.Stat("go.mod"); err != nil {
		return errors.New("run from the module root (no go.mod here)")
	}
	rows, err := assumptions.Load(assumptions.Dir)
	if err != nil {
		return err
	}
	page, err := os.ReadFile(assumptions.Page)
	if err != nil {
		return err
	}
	want, err := assumptions.Render(page, rows)
	if err != nil {
		return err
	}
	if bytes.Equal(page, want) {
		return nil
	}
	if check {
		return fmt.Errorf("%s does not match %s: run go run ./cmd/assumptions (or scripts/regen.sh) and commit the result", assumptions.Page, assumptions.Dir)
	}
	return os.WriteFile(assumptions.Page, want, 0o644)
}
