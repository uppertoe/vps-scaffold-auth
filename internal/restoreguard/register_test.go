package restoreguard

import (
	"context"
	"testing"
)

// A kind a build registers is replayed with exactly its arguments; a
// built-in kind or a second registration panics.
func TestRegisterReplay(t *testing.T) {
	was := registryFrozen.Load()
	registryFrozen.Store(false)
	t.Cleanup(func() { registryFrozen.Store(was) })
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
	if !registryFrozen.Load() {
		t.Error("a replay left the registry open")
	}
	registryFrozen.Store(false)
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

// Once a guard is opened, no kind may be registered; and an entry of a kind
// nobody registered fails at replay, counted, never skipped.
func TestRegisterReplayAfterOpenPanics(t *testing.T) {
	was := registryFrozen.Load()
	t.Cleanup(func() { registryFrozen.Store(was) })
	registryFrozen.Store(false)
	Open("", nil, nil)
	defer func() {
		if recover() == nil {
			t.Error("a kind was registered after a guard was opened")
		}
		if _, ok := extraKinds["test-late"]; ok {
			delete(extraKinds, "test-late")
			t.Error("the late kind was kept")
		}
	}()
	RegisterReplay("test-late", 1, func(context.Context, DB, []string) error { return nil })
}

func TestReplayOfAnUnknownKindFails(t *testing.T) {
	g := &Guard{}
	out := g.Replay(context.Background(), []Entry{{Kind: "never-registered", Args: []string{"x"}}})
	if out.Failed != 1 {
		t.Errorf("an unknown kind: %d failed, want 1", out.Failed)
	}
}
