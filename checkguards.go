package main

import (
	"fmt"
	"io"
	"os"

	"github.com/uppertoe/vps-scaffold-auth/internal/guardcontract"
)

// maxCatalogue bounds the catalogue -check-guards reads; the shipped one is
// about 20 KB.
const maxCatalogue = 1 << 20

// runCheckGuards is -check-guards FILE: it checks a server's Caddy catalogue
// (apps/auth/auth.caddy) against the guard contract its first line declares,
// as this gateway defines it: every guard, gate and helper snippet of that
// version, identical once comments, blank lines and spacing are dropped, and
// the auth host's security lines. It prints each difference with a line diff
// on stderr and returns 1, or prints one line naming the version and returns
// 0. It reads only the file, and needs no settings.
func runCheckGuards(path string, stdout, stderr io.Writer) int {
	f, err := os.Open(path)
	if err != nil {
		fmt.Fprintf(stderr, "problem: %v\n", err)
		return 1
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCatalogue+1))
	if err != nil {
		fmt.Fprintf(stderr, "problem: %s: %v\n", path, err)
		return 1
	}
	if len(raw) > maxCatalogue {
		fmt.Fprintf(stderr, "problem: %s is larger than %d bytes, so it is not a Caddy catalogue\n", path, maxCatalogue)
		return 1
	}
	n, problems := guardcontract.CheckServer(string(raw))
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(stderr, "problem: %s: %s\n", path, p)
		}
		fmt.Fprintf(stderr, "The catalogue does not keep the guard contract it declares: %d %s. Copy deploy/auth.caddy from the gateway release into it, keeping the server's own snippets under their own names.\n",
			len(problems), map[bool]string{true: "problem", false: "problems"}[len(problems) == 1])
		return 1
	}
	fmt.Fprintf(stdout, "%s keeps guard contract %d.\n", path, n)
	return 0
}
