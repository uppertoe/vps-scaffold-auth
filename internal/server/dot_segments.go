// Dot segments in the path a guard asks about.

package server

import "strings"

// hasDotSegment reports whether the path of uri (a request URI, as Caddy
// sends it in X-Forwarded-Uri) has a segment that is "." or "..", or that
// begins with "..;" or ".;", as written, decoded once or decoded twice.
//
// Caddy matches a guard's path against the cleaned path, but passes the
// request on as written. A segment like "..;" is not a dot segment to Caddy,
// so /emergency/..;/home matches a guard on /emergency/* and reaches the
// app, where Tomcat and other Java servers drop the ";" parameter and read
// it as /home: a card kept to /emergency/* would open the rest of the app.
// Percent-encoding hides the same thing from a check that does not decode
// ("%2e%2e;", or "%252e%252e;" for an app that decodes twice). No page a
// browser asks for has such a segment, since a browser removes dot segments
// before it sends a request, so the gateway refuses them all, as it refuses a
// request for an app or role the manifest does not declare (policy.GuardProblem).
func hasDotSegment(uri string) bool {
	path := uri
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	for range 3 {
		if dotSegmentIn(path) {
			return true
		}
		decoded := percentDecode(path)
		if decoded == path {
			return false
		}
		path = decoded
	}
	return false
}

// otherDots are spellings of "." that some servers read as one: the overlong
// UTF-8 form (%c0%ae once decoded), IIS's %u002e, and the fullwidth full stop
// U+FF0E, which some decoders fold to ".". Each is read as "." before the
// segments are checked. No ordinary path has a segment made only of these.
var otherDots = strings.NewReplacer(
	"\xc0\xae", ".", "\uff0e", ".",
	"%u002e", ".", "%u002E", ".", "%U002e", ".", "%U002E", ".",
)

// dotSegmentIn checks the segments of an already decoded path. A backslash
// separates segments as well as a slash, since some servers read it as one.
func dotSegmentIn(path string) bool {
	path = otherDots.Replace(path)
	for _, seg := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == "." || seg == ".." || strings.HasPrefix(seg, "..;") || strings.HasPrefix(seg, ".;") {
			return true
		}
	}
	return false
}

// percentDecode decodes every well-formed %XX escape in s and leaves any
// other "%" as it is. url.PathUnescape refuses the whole string at the first
// malformed escape, which would let one stray "%" hide an encoded dot
// segment elsewhere in the path.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c >= 'a':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}
