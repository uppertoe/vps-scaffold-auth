package restoreguard

import (
	"context"
	"testing"
)

// A kind a build registers is replayed with exactly its arguments; a
// built-in kind or a second registration panics.
func TestRegisterReplay(t *testing.T) {
	var got []string
	RegisterReplay("test-extra", 2, func(_ context.Context, _ DB, args []string) error {
		got = append(got, args...)
		return nil
	})
	t.Cleanup(func() { delete(extraKinds, "test-extra") })
	g := &Guard{}
	out := g.Replay(context.Background(), []Entry{
		{Kind: "test-extra", Args: []string{"a", "b"}},
		{Kind: "test-extra", Args: []string{"only one"}},
	})
	if len(got) != 2 || got[0] != "a" || got[1] != "b" || out.Failed != 1 {
		t.Errorf("replayed %v, %d failed", got, out.Failed)
	}
	for _, kind := range []string{KindPasskey, KindRole, KindVoid, "", "test-extra"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("registering %q did not panic", kind)
				}
			}()
			RegisterReplay(kind, 1, func(context.Context, DB, []string) error { return nil })
		}()
	}
}
