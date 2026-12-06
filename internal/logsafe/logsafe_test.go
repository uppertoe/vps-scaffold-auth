package logsafe

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// Value and Err turn every character that could break or disguise a log
// line into a space, and cut what is too long at a character boundary.
func TestValueAndErr(t *testing.T) {
	if got := Value("a\r\nb\tc\u0085d\u2028e\u202ef"); got != "a  b c d e f" {
		t.Errorf("Value = %q", got)
	}
	if got := Err(errors.New("x\ny")); got != "x y" {
		t.Errorf("Err = %q", got)
	}
	if got := Err(nil); got != "<nil>" {
		t.Errorf("Err(nil) = %q", got)
	}
	long := strings.Repeat("é", MaxError)
	if got := Value(long); len(got) > MaxValue+len("…") || !utf8.ValidString(got) {
		t.Errorf("Value of %d bytes = %d bytes", len(long), len(got))
	}
	if got := Err(errors.New(long)); len(got) > MaxError+len("…") || len(got) <= MaxValue+len("…") || !utf8.ValidString(got) {
		t.Errorf("Err of %d bytes = %d bytes", len(long), len(got))
	}
}

// A cut that would fall inside a character of three or four bytes moves back
// to the character's start, so the line stays valid UTF-8.
func TestCutKeepsWholeCharacters(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		clean    func(string) string
		limit    int
	}{
		{"three-byte value", "a" + strings.Repeat("€", MaxValue), Value, MaxValue},
		{"four-byte value", "abc" + strings.Repeat("😀", MaxValue), Value, MaxValue},
		{"three-byte error", "ab" + strings.Repeat("€", MaxError), func(s string) string { return Err(errors.New(s)) }, MaxError},
		{"four-byte error", "a" + strings.Repeat("😀", MaxError), func(s string) string { return Err(errors.New(s)) }, MaxError},
	} {
		if utf8.RuneStart(tc.in[tc.limit]) {
			t.Fatalf("%s: the limit falls on a character's start, so the case proves nothing", tc.name)
		}
		got := tc.clean(tc.in)
		body := strings.TrimSuffix(got, "…")
		if !utf8.ValidString(got) || body == got || len(body) > tc.limit || len(body) <= tc.limit-4 || !strings.HasPrefix(tc.in, body) {
			t.Errorf("%s: cut to %d bytes, %q…", tc.name, len(body), got[max(0, len(got)-12):])
		}
	}
}

// The Arabic letter mark and the zero-width characters are made spaces too,
// so two values that differ cannot look the same in the log.
func TestUnsafeCoversInvisibleCharacters(t *testing.T) {
	for _, r := range []rune{0x061c, 0x200b, 0x200c, 0x200d, 0x2060, 0xfeff} {
		if got := Value("a" + string(r) + "b"); got != "a b" {
			t.Errorf("U+%04X: Value = %q", r, got)
		}
	}
	if got := Value("é€😀 ok"); got != "é€😀 ok" {
		t.Errorf("ordinary text changed: %q", got)
	}
}
