package main

import (
	"bytes"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

const demoPkg = "github.com/uppertoe/vps-scaffold-auth/internal/demo"

// deps lists the packages the gateway's binary is built from, with tags.
func deps(t *testing.T, tags string) []string {
	t.Helper()
	args := []string{"list", "-deps"}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	out, err := exec.Command("go", append(args, ".")...).Output()
	if err != nil {
		t.Fatalf("go %v: %v", args, err)
	}
	return strings.Fields(string(out))
}

// The standard binary is built from no demonstration package, and the
// demonstration binary is, so the test can tell the two apart.
func TestStandardBuildHasNoDemoPackage(t *testing.T) {
	has := func(pkgs []string) bool {
		for _, p := range pkgs {
			if p == demoPkg || strings.HasPrefix(p, demoPkg+"/") {
				return true
			}
		}
		return false
	}
	if has(deps(t, "")) {
		t.Error("the standard build depends on internal/demo")
	}
	if !has(deps(t, "demo")) {
		t.Error("the demonstration build does not depend on internal/demo, so this test cannot see a difference")
	}
}

// demoTagFiles are the only files outside internal/demo that may carry the
// demo build tag (and, in internal/store and internal/server alone, a
// _demo.go file of the demonstration's queries or handlers), and stdTagFiles the only ones that may carry !demo: a
// build_standard file, or a test (a test of the standard build alone, so
// that go test -tags demo ./... runs every other). Each build file is a
// small file of one package's build-specific constants or checks; anything
// else that only one build compiles must live in internal/demo.
var (
	demoTagFiles = regexp.MustCompile(`(^|/)(build_demo(_test)?\.go|[a-z0-9_]+_demo_test\.go)$|^internal/(store|server)/[a-z0-9_]+_demo\.go$`)
	stdTagFiles  = regexp.MustCompile(`(^|/)(build_standard\.go|[a-z0-9_]+_test\.go)$`)
	demoTag      = regexp.MustCompile(`(^|[^!\w])demo\b`)
	notDemoTag   = regexp.MustCompile(`!demo\b`)
)

// No file hides demonstration code under the tag outside the allowed
// places: a file tagged demo is in internal/demo or is a build_demo file,
// and a file tagged !demo is a build_standard file.
func TestDemoTagOnlyInDemoFiles(t *testing.T) {
	fset := token.NewFileSet()
	seen := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.PackageClauseOnly)
		if err != nil {
			return err
		}
		var constraint string
		for _, g := range f.Comments {
			for _, c := range g.List {
				if strings.HasPrefix(c.Text, "//go:build ") {
					constraint = c.Text
				}
				// A legacy "// +build" line constrains the build too.
				if strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(c.Text, "//")), "+build ") && strings.Contains(c.Text, "demo") {
					t.Errorf("%s has a legacy +build line naming demo; use //go:build", path)
				}
			}
		}
		inDemo := strings.HasPrefix(filepath.ToSlash(path), "internal/demo/")
		switch {
		case notDemoTag.MatchString(constraint):
			seen++
			if !stdTagFiles.MatchString(filepath.ToSlash(path)) {
				t.Errorf("%s carries %q; only build_standard files may", path, constraint)
			}
		case demoTag.MatchString(strings.TrimPrefix(constraint, "//go:build ")):
			seen++
			if !inDemo && !demoTagFiles.MatchString(filepath.ToSlash(path)) {
				t.Errorf("%s carries %q; demonstration code belongs in internal/demo", path, constraint)
			}
		case inDemo && filepath.Base(path) != "doc.go":
			t.Errorf("%s in internal/demo has no demo tag", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 6 {
		t.Errorf("found only %d tagged files; the scan is not seeing them", seen)
	}
}

// internal/demo/doc.go, the one untagged file, declares nothing.
func TestDemoDocDeclaresNothing(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "internal/demo/doc.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Decls) != 0 {
		t.Errorf("internal/demo/doc.go has %d declarations", len(f.Decls))
	}
}

// -version names the build, as the image's label does.
func TestVersionNamesTheBuild(t *testing.T) {
	var out bytes.Buffer
	if code := runVersion(&out); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(out.String(), "interlock build="+config.Build+" revision=") {
		t.Errorf("-version printed %q", out.String())
	}
}

// The Dockerfile maps the build to its tags only through build-tags.sh,
// which knows two builds, and labels the image with the same build.
func TestImageBuildMapping(t *testing.T) {
	for build, want := range map[string]string{"standard": "", "demo": "demo"} {
		out, err := exec.Command("sh", "scripts/build-tags.sh", build).Output()
		if err != nil || string(out) != want {
			t.Errorf("build-tags.sh %s = %q, %v; want %q", build, out, err, want)
		}
	}
	for _, bad := range []string{"", "prod", "Demo", "demo ", "standard,demo", "-tags=demo"} {
		if out, err := exec.Command("sh", "scripts/build-tags.sh", bad).Output(); err == nil {
			t.Errorf("build-tags.sh %q succeeded with %q", bad, out)
		}
	}
	df, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"ARG GATEWAY_BUILD=standard",
		`RUN tags="$(sh scripts/build-tags.sh "$GATEWAY_BUILD")" && \`,
		`CGO_ENABLED=0 go build -trimpath -tags "$tags" -ldflags="-s -w" -o /out/auth .`,
		"LABEL org.backbar.gateway.build=$GATEWAY_BUILD",
	} {
		if !bytes.Contains(df, []byte(line)) {
			t.Errorf("the Dockerfile lacks %q", line)
		}
	}
	if n := bytes.Count(df, []byte("go build")); n != 1 {
		t.Errorf("the Dockerfile builds %d times; want one build, through build-tags.sh", n)
	}
	di, err := os.ReadFile(".dockerignore")
	if err != nil || !bytes.Contains(di, []byte("!scripts/build-tags.sh")) {
		t.Error(".dockerignore leaves build-tags.sh out of the image's build context")
	}
}

// runCheckAll is runCheck with what it printed to stdout and stderr joined.
func runCheckAll(t *testing.T) (int, string) {
	t.Helper()
	code, out, errOut := runCheck(t)
	return code, out + errOut
}
