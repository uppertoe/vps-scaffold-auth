package softauthn

import (
	"os"
	"path/filepath"
	"testing"
)

// Save writes the key with mode 0600 and replaces a link at the path rather
// than writing through it; Reserve refuses anything already there.
func TestSaveNeverWidensOrFollows(t *testing.T) {
	dir := t.TempDir()
	a := New()
	c, err := a.Credential("auth.example.com", "https://auth.example.com")
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cred.json")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if err := Reserve(path); err == nil {
		t.Fatal("Reserve made a file over a link")
	}
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("Save wrote through the link")
	}
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the saved file: %v, %v", fi.Mode(), err)
	}
	back, err := LoadCredential(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := back.Authenticator()
	if err != nil || !b.Key.Equal(a.Key) {
		t.Fatalf("the saved key does not load back: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("Save left %d files", len(entries))
	}
}
