// Package logsafe makes a value from a request, the database or another
// server safe to write into a log line (ASVS V16.4.1): it cannot break the
// line, start one of its own, or make the line read in another order.
package logsafe

import "strings"

// MaxValue bounds a value in the log, in bytes.
const MaxValue = 120

// MaxError bounds an error in the log, in bytes. It is longer than MaxValue
// so that the operator keeps the wrapped causes.
const MaxError = 400

// Unsafe reports whether r could break or disguise a log line: a C0 or C1
// control character (line breaks included), DEL, a Unicode line or paragraph
// separator, a bidirectional control (the Arabic letter mark U+061C
// included), which can make a line read in another order than it was
// written, or a zero-width character (U+200B to U+200D, U+2060, U+FEFF),
// which can make two values that differ look the same.
func Unsafe(r rune) bool {
	switch {
	case r < ' ', r >= 0x7f && r <= 0x9f, r == 0x2028, r == 0x2029:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0x200b && r <= 0x200d, r == 0x2060, r == 0xfeff:
		return true
	}
	return false
}

// Value is v as the log may carry it: every character Unsafe refuses, line
// breaks included, becomes a space, and anything past MaxValue bytes is cut
// and marked.
func Value(v string) string { return clean(v, MaxValue) }

// Err is err's message as the log may carry it, cleaned as Value cleans a
// value and cut at MaxError bytes. A nil error is "<nil>", as %v writes it.
func Err(err error) string {
	if err == nil {
		return "<nil>"
	}
	return clean(err.Error(), MaxError)
}

// Line is v cleaned as Value cleans it, but never cut: for a sentence in
// the program's own words that may carry a value.
func Line(v string) string {
	return strings.Map(func(r rune) rune {
		if Unsafe(r) {
			return ' '
		}
		return r
	}, v)
}

// Stack is v cleaned as Line cleans it, but keeping its line breaks and
// tabs: for a goroutine stack, which the log writes whole and JSON escapes.
func Stack(v string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && Unsafe(r) {
			return ' '
		}
		return r
	}, v)
}

// Clip is v cleaned as Value cleans it and cut at limit bytes.
func Clip(v string, limit int) string { return clean(v, limit) }

func clean(v string, limit int) string {
	v = Line(v)
	if len(v) > limit {
		cut := limit
		for cut > 0 && v[cut]&0xC0 == 0x80 {
			cut--
		}
		v = v[:cut] + "…"
	}
	return v
}
