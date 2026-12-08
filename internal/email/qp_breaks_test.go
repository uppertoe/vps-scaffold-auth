package email

import "testing"

// TestQPBodyLineBreaks pins how the encoder writes line breaks, which G100
// relies on: an LF, a CRLF and a bare CR in the input each become a CRLF line
// break, so the encoded body holds no bare CR or LF. A dot after any of them
// then begins a line, and net/smtp's DATA writer stuffs it.
func TestQPBodyLineBreaks(t *testing.T) {
	for in, want := range map[string]string{
		"a\nb":     "a\r\nb",
		"a\r\nb":   "a\r\nb",
		"a\rb":     "a\r\nb",
		"a\r.b\rc": "a\r\n.b\r\nc",
		"a\r\r\nb": "a\r\n\r\nb",
	} {
		if got := qpBody(in); got != want {
			t.Errorf("qpBody(%q) = %q, want %q", in, got, want)
		}
	}
}
