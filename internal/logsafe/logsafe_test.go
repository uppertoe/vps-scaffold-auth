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
