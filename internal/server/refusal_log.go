// The log of refused requests (ASVS V16.3.2, V16.3.3 and V16.4.1).

package server

import (
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// The kinds of refusal the log records. Each kind has its own allowance, so
// a flood of one cannot hide another; the admin pages' refusals are kinds of
// their own, so that anonymous posts to the public forms cannot hide them.
const (
	refusedRole           = "role"             // a signed-in reader whose roles do not admit them
	refusedGuard          = "guard"            // a guard the manifest does not allow
	refusedDots           = "dot segment"      // a guarded path with a dot segment
	refusedOrigin         = "origin"           // a public form posted from another origin
	refusedAdminOrigin    = "admin origin"     // an admin post from another origin
	refusedAdminFormToken = "admin form token" // an admin post whose form token failed
)

// Each kind may log refusalLogBurst lines in each refusalLogWindow, and one
// client address refusalLogPerClient of them; the rest are counted, and the
// count is logged with the kind's next line. At 300 bytes a line, a kind
// flooded all day writes about 4 MB.
const (
	refusalLogBurst     = 10
	refusalLogPerClient = 3
	refusalLogWindow    = time.Minute
)

// refusalLog bounds how many refusals reach the process log.
type refusalLog struct {
	mu    sync.Mutex
	kinds map[string]*refusalWindow
}

// refusalWindow is one kind's allowance. clients counts the lines each
// address has logged in the window; only an address that logged a line is
// kept, so it holds at most refusalLogBurst entries.
type refusalWindow struct {
	start           time.Time
	logged, dropped int
	clients         map[string]int
}

func newRefusalLog() *refusalLog {
	return &refusalLog{kinds: make(map[string]*refusalWindow)}
}

// allow reports whether a refusal of kind from client may be logged at now.
// When it may, and the window before left some unlogged, it also returns
// their number and when that window began.
func (l *refusalLog) allow(kind, client string, now time.Time) (ok bool, dropped int, since time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.kinds[kind]
	if w == nil {
		w = &refusalWindow{start: now, clients: map[string]int{}}
		l.kinds[kind] = w
	}
	// A new window starts empty, so its first refusal is always logged,
	// with the count the window before left.
	if now.Sub(w.start) >= refusalLogWindow || now.Before(w.start) {
		dropped, since = w.dropped, w.start
		*w = refusalWindow{start: now, clients: map[string]int{}}
	}
	if w.logged >= refusalLogBurst || w.clients[client] >= refusalLogPerClient {
		w.dropped++
		return false, 0, time.Time{}
	}
	w.logged++
	w.clients[client]++
	return true, dropped, since
}

// flush returns each kind's count of refusals not yet logged and when its
// window began, and clears them.
func (l *refusalLog) flush() map[string]refusalWindow {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]refusalWindow{}
	for kind, w := range l.kinds {
		if w.dropped > 0 {
			out[kind] = refusalWindow{start: w.start, dropped: w.dropped}
			w.dropped = 0
		}
	}
	return out
}

// FlushRefusals logs, for each kind, the refusals the allowance left
// unlogged since its window began. The gateway calls it as it shuts down.
func (s *Server) FlushRefusals() {
	for kind, w := range s.refusals.flush() {
		log.Printf("refused (%s): %s", kind, droppedNote(w.dropped, w.start))
	}
}

// droppedNote is how the log counts refusals left out.
func droppedNote(n int, since time.Time) string {
	return fmt.Sprintf("%d more refused since %s were not logged", n, since.UTC().Format(time.RFC3339))
}

// logRefusal logs a refused request of kind, within the kind's allowance:
// the refusal, the route or host, and the client address. The caller passes
// only values that hold no secret: never a cookie, a form token, a code or
// a path, which may carry a card's or an invitation's token. Every value is
// passed through logValue, so a request cannot write a line of its own.
func (s *Server) logRefusal(kind string, r *http.Request, format string, args ...any) {
	client := clientIP(r)
	ok, dropped, since := s.refusals.allow(kind, client, s.now())
	if !ok {
		return
	}
	for i, a := range args {
		if v, isString := a.(string); isString {
			args[i] = logValue(v)
		}
	}
	line := fmt.Sprintf("refused (%s): %s; client %s", kind, fmt.Sprintf(format, args...), logValue(client))
	if dropped > 0 {
		line += " (" + droppedNote(dropped, since) + ")"
	}
	log.Print(line)
}

// unsafeInLog reports whether r could break or disguise a log line: a C0 or
// C1 control character (line breaks included), DEL, a Unicode line or
// paragraph separator, or a bidirectional control, which can make a line
// read in another order than it was written.
func unsafeInLog(r rune) bool {
	switch {
	case r < ' ', r >= 0x7f && r <= 0x9f, r == 0x2028, r == 0x2029:
		return true
	case r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}

// maxLogValue bounds a request value in the log, in bytes.
const maxLogValue = 120

// logValue is v as the log may carry it: every character unsafeInLog
// refuses, line breaks included, becomes a space (ASVS V16.4.1), and
// anything past maxLogValue bytes is cut and marked.
func logValue(v string) string {
	v = strings.Map(func(r rune) rune {
		if unsafeInLog(r) {
			return ' '
		}
		return r
	}, v)
	if len(v) > maxLogValue {
		cut := maxLogValue
		for cut > 0 && !utf8RuneStart(v[cut]) {
			cut--
		}
		v = v[:cut] + "…"
	}
	return v
}

// utf8RuneStart reports whether b starts a UTF-8 character.
func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }

// route is the pattern that served r ("POST /invite/{token}"), never the
// path itself, which may carry a token.
func route(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	return r.Method
}
