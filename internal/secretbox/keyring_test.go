package secretbox

import (
	"bytes"
	"testing"
)

var (
	oldKey = bytes.Repeat([]byte{1}, 32)
	newKey = bytes.Repeat([]byte{2}, 32)
)

// During a rotation the keyring seals with the current key and opens a
// value sealed with the previous key, naming which key opened it; once
// retired, it refuses that value. Without a previous key it opens with the
// current key alone.
func TestKeyringFallsBackUntilRetired(t *testing.T) {
	old, _ := New(oldKey)
	sealedOld, err := old.Seal("secret")
	if err != nil {
		t.Fatal(err)
	}
	k, err := NewKeyring(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if !k.Rotating() {
		t.Fatal("a keyring with a previous key is not rotating")
	}
	if got, which, err := k.OpenWhich(sealedOld); err != nil || got != "secret" || which != Previous {
		t.Fatalf("OpenWhich(previous) = %q, %v, %v", got, which, err)
	}
	sealedNew, err := k.Seal("secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Open(sealedNew); err == nil {
		t.Error("the keyring sealed with the previous key")
	}
	if got, which, err := k.OpenWhich(sealedNew); err != nil || got != "secret" || which != Current {
		t.Fatalf("OpenWhich(current) = %q, %v, %v", got, which, err)
	}
	k.Retire()
	if k.Rotating() {
		t.Error("a retired keyring is still rotating")
	}
	if _, err := k.Open(sealedOld); err == nil {
		t.Error("a retired keyring still opens a value sealed with the previous key")
	}
	if got, err := k.Open(sealedNew); err != nil || got != "secret" {
		t.Errorf("a retired keyring does not open its own value: %q, %v", got, err)
	}

	alone, err := NewKeyring(newKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if alone.Rotating() {
		t.Error("a keyring without a previous key is rotating")
	}
	if _, err := alone.Open(sealedOld); err == nil {
		t.Error("a keyring without a previous key opens another key's value")
	}
}

// A previous key equal to the current one is refused, as is a previous key
// of the wrong length.
func TestKeyringRefusesASamePreviousKey(t *testing.T) {
	if _, err := NewKeyring(newKey, bytes.Clone(newKey)); err == nil {
		t.Error("a previous key equal to the current one was accepted")
	}
	if _, err := NewKeyring(newKey, []byte("short")); err == nil {
		t.Error("a short previous key was accepted")
	}
}
