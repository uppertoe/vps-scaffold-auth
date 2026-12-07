package store

import (
	"context"
	"testing"
	"time"
)

func TestPasskeysStoreAndScope(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	mk := func(email, cred string) int64 {
		id, err := s.CreatePasskey(ctx, Passkey{Email: email, CredentialID: []byte(cred), Alg: -7, PublicKey: []byte("k"), UserHandle: []byte("h"), Label: "x", CreatedAt: now})
		if err != nil {
			t.Fatalf("create %s: %v", cred, err)
		}
		return id
	}
	a1 := mk("a@example.com", "cred-a1")
	mk("a@example.com", "cred-a2")
	b1 := mk("b@example.com", "cred-b1")

	if _, err := s.CreatePasskey(ctx, Passkey{Email: "b@example.com", CredentialID: []byte("cred-a1"), Alg: -7, PublicKey: []byte("k"), UserHandle: []byte("h"), CreatedAt: now}); err == nil {
		t.Fatal("a credential ID already stored for someone else was accepted")
	}
	p, ok, err := s.PasskeyByCredentialID(ctx, []byte("cred-b1"))
	if err != nil || !ok || p.ID != b1 || p.Email != "b@example.com" || !p.LastUsedAt.IsZero() {
		t.Fatalf("lookup: %+v ok=%v err=%v", p, ok, err)
	}
	if err := s.TouchPasskey(ctx, b1, 7, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if p, _, _ := s.GetPasskey(ctx, b1); p.SignCount != 7 || !p.LastUsedAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("touch not recorded: %+v", p)
	}
	// One person cannot remove another's passkey by ID.
	if ok, err := s.DeletePasskey(ctx, "a@example.com", b1); err != nil || ok {
		t.Fatalf("a removed b's passkey: ok=%v err=%v", ok, err)
	}
	if ok, _ := s.DeletePasskey(ctx, "a@example.com", a1); !ok {
		t.Fatal("a could not remove their own passkey")
	}
	if n, _ := s.DeletePasskeys(ctx, "a@example.com"); n != 1 {
		t.Fatalf("remove all: %d, want 1", n)
	}
	if l, _ := s.ListPasskeys(ctx, "b@example.com"); len(l) != 1 {
		t.Fatalf("b's passkeys after a's removal: %d", len(l))
	}
}

// A session names the passkey that started it by ID, and renewal ends the
// session once that ID is gone. IDs must therefore never be reused, even for
// the highest ID after it is deleted (a plain rowid would reuse it).
func TestPasskeyIDsAreNeverReused(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	p := Passkey{Email: "a@example.com", Alg: -7, PublicKey: []byte("k"), UserHandle: []byte("h"), CreatedAt: time.Unix(1, 0)}
	p.CredentialID = []byte("one")
	first, _ := s.CreatePasskey(ctx, p)
	s.DeletePasskeys(ctx, "a@example.com")
	p.CredentialID = []byte("two")
	second, _ := s.CreatePasskey(ctx, p)
	if second == first {
		t.Fatalf("passkey ID %d was reused after deletion", first)
	}
}

// A passkey records the kind of device it was added on and what the browser
// reported about it; one stored without a kind reads as a phone, as every
// passkey from before computers could hold one does.
func TestPasskeyDeviceIsRecorded(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	pc, err := s.CreatePasskey(ctx, Passkey{Email: "a@example.com", CredentialID: []byte("pc"), Alg: -7, PublicKey: []byte("k"), UserHandle: []byte("h"),
		Device: DeviceComputer, Attachment: "platform", Transports: "internal", CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.CreatePasskey(ctx, Passkey{Email: "a@example.com", CredentialID: []byte("old"), Alg: -7, PublicKey: []byte("k"), UserHandle: []byte("h"), CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if p, _, _ := s.GetPasskey(ctx, pc); p.Device != DeviceComputer || p.Attachment != "platform" || p.Transports != "internal" {
		t.Fatalf("computer passkey: %+v", p)
	}
	if p, _, _ := s.GetPasskey(ctx, old); p.Device != DevicePhone {
		t.Fatalf("a passkey with no kind reads as %q", p.Device)
	}
}

// A passkey's algorithm is stored as given, and a passkey without one is
// refused rather than taken to be ES256.
func TestPasskeyAlgorithmIsStored(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1, 0)
	if _, err := s.CreatePasskey(ctx, Passkey{Email: "a@example.com", CredentialID: []byte("none"), PublicKey: []byte("k"), UserHandle: []byte("h"), CreatedAt: now}); err == nil {
		t.Error("a passkey without an algorithm was stored")
	}
	for i, alg := range []int{-7, -8, -50} {
		cred := []byte{byte(i)}
		if _, err := s.CreatePasskey(ctx, Passkey{Email: "a@example.com", CredentialID: cred, Alg: alg, PublicKey: []byte("k"), UserHandle: []byte("h"), CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if p, _, err := s.PasskeyByCredentialID(ctx, cred); err != nil || p.Alg != alg {
			t.Errorf("stored %d, read %d (%v)", alg, p.Alg, err)
		}
	}
}
