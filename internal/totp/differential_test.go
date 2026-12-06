package totp

// This test runs pquerna/otp v1.5.0, which this package replaced, beside the
// new code. It is the only importer of pquerna/otp, and goes, with the
// dependency, once it has run in CI.

import (
	"crypto/rand"
	"encoding/base32"
	mrand "math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp"
	pq "github.com/pquerna/otp/totp"
)

func pqValidate(code, secret string, at time.Time) bool {
	ok, _ := pq.ValidateCustom(code, secret, at.UTC(), pq.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	return ok
}

// On thousands of random secrets and times, step edges among them, the new
// code makes the same codes as pquerna/otp, accepts and refuses the same
// submissions, and writes the same URLs.
func TestDifferentialAgainstPquerna(t *testing.T) {
	r := mrand.New(mrand.NewPCG(1, 2))
	const secrets = 2000
	checks := 0
	for i := 0; i < secrets; i++ {
		size := []int{10, 16, 20, 32}[i%4]
		raw := make([]byte, size)
		_, _ = rand.Read(raw)
		secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
		// Stored secrets are upper case; a lower-case or padded copy is
		// read the same way by both.
		forms := []string{secret, strings.ToLower(secret), base32.StdEncoding.EncodeToString(raw), " " + secret + " "}
		base := int64(r.IntN(4_000_000_000))
		edge := base - base%30
		for _, at := range []int64{base, edge, edge - 1, edge + 1, edge + 29, 0, 1} {
			when := time.Unix(at, 0)
			want, err := pq.GenerateCode(secret, when)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := GenerateCode(secret, when); err != nil || got != want {
				t.Fatalf("secret %s at %d: code %q, %v; pquerna %q", secret, at, got, err, want)
			}
			var subs []string
			for _, d := range []int64{-2, -1, 0, 1, 2} {
				c, _ := pq.GenerateCode(secret, time.Unix(at+d*30, 0))
				subs = append(subs, c, " "+c+" ", c[:5], c+"0")
			}
			subs = append(subs, "", "000000", "abcdef", "12 456", "１２３４５６")
			for _, form := range forms {
				for _, sub := range subs {
					checks++
					if got, want := validateAt(sub, form, when), pqValidate(sub, form, when); got != want {
						t.Fatalf("validate %q against %q at %d: %v; pquerna %v", sub, form, at, got, want)
					}
				}
			}
		}
		// The URL is compared for issuers TOTP_ISSUER now refuses as well (&,
		// =, ?, #, :), since KeyURL itself writes them as the library did.
		issuer := []string{"example.com", "Example Hospital", "a&b=c", "Ünïcode", "x/y?z#", "a:b"}[i%6]
		account := []string{"a@example.com", "first.last+tag@example.org", "a b@example.com"}[i%3]
		key, err := pq.Generate(pq.GenerateOpts{Issuer: issuer, AccountName: account, Secret: raw})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := KeyURL(issuer, account, secret); err != nil || got != key.URL() {
			t.Fatalf("KeyURL(%q, %q): %q, %v; pquerna %q", issuer, account, got, err, key.URL())
		}
		if got, err := keyURL(issuer, account, secret); err != nil || got != key.URL() {
			t.Fatalf("keyURL(%q, %q): %q, %v; pquerna %q", issuer, account, got, err, key.URL())
		}
	}
	// An empty, blank or non-ASCII secret, or one shorter than ten bytes,
	// is refused by the new code. pquerna/otp accepted an empty or blank
	// secret as an empty HMAC key, whose codes anyone can compute, so these
	// are the one place the two differ on purpose; the rest of the refusals
	// match (below).
	for _, short := range []string{"", " ", "\t", "Ünïcode", "MFRGG", "MFRGGZDFMZTWQ2I"} {
		for _, at := range []int64{0, 1_800_000_000} {
			when := time.Unix(at, 0)
			c, _ := pq.GenerateCode(short, when)
			checks++
			if c != "" && validateAt(c, short, when) {
				t.Errorf("secret %q: a code was accepted", short)
			}
		}
	}
	// Malformed secrets are refused by both.
	for _, bad := range []string{"not base32!", "ABC DEF", "A1B2C3D4", "========"} {
		for _, at := range []int64{0, 1_800_000_000} {
			checks++
			if got, want := validateAt("123456", bad, time.Unix(at, 0)), pqValidate("123456", bad, time.Unix(at, 0)); got != want {
				t.Errorf("secret %q: %v; pquerna %v", bad, got, want)
			}
		}
	}
	t.Logf("%d secrets, %d validations compared", secrets, checks)
}

// A secret enrolled by pquerna/otp (an authenticator set up before the
// change) is read and checked as before, and a secret enrolled now is one
// pquerna/otp accepts.
func TestEnrolledAuthenticatorsKeepWorking(t *testing.T) {
	old, err := pq.Generate(pq.GenerateOpts{Issuer: "example.com", AccountName: "admin@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code, _ := pq.GenerateCode(old.Secret(), now)
	if !validateAt(code, old.Secret(), now) {
		t.Error("a code from a secret pquerna enrolled is refused")
	}
	if u, _ := KeyURL("example.com", "admin@example.com", old.Secret()); u != old.URL() {
		t.Errorf("KeyURL of an old secret = %q, pquerna wrote %q", u, old.URL())
	}
	en, _ := Enroll("example.com", "admin@example.com")
	mine, _ := GenerateCode(en.Secret, now)
	if !pqValidate(mine, en.Secret, now) {
		t.Error("pquerna refuses a code from a secret enrolled now")
	}
}
