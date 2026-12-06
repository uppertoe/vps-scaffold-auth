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
// a flood of one cannot hide another.
const (
	refusedRole      = "role"        // a signed-in reader whose roles do not admit them
	refusedGuard     = "guard"       // a guard the manifest does not allow
	refusedDots      = "dot segment" // a guarded path with a dot segment
	refusedOrigin    = "origin"      // a post from another origin
	refusedFormToken = "form token"  // an admin post whose form token failed
)

// refusalLogBurst lines of each kind are logged in each refusalLogWindow;
// the rest are counted, and the count is logged with the kind's next line.
// At 300 bytes a line, a kind flooded all day writes about 4 MB.
const (
	refusalLogBurst  = 10
	refusalLogWindow = time.Minute
)

// refusalLog bounds how many refusals reach the process log.
type refusalLog struct {
	mu    sync.Mutex
	kinds map[string]*refusalWindow
}

type refusalWindow struct {
	start           time.Time
	logged, dropped int
}

func newRefusalLog() *refusalLog {
	return &refusalLog{kinds: make(map[string]*refusalWindow)}
}

// allow reports whether a refusal of kind may be logged at now, and how many
// of that kind went unlogged in the window before.
func (l *refusalLog) allow(kind string, now time.Time) (ok bool, dropped int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.kinds[kind]
	if w == nil {
		w = &refusalWindow{start: now}
		l.kinds[kind] = w
	}
	if now.Sub(w.start) >= refusalLogWindow || now.Before(w.start) {
		dropped = w.dropped
		*w = refusalWindow{start: now}
	}
	if w.logged >= refusalLogBurst {
		w.dropped++
		return false, 0
	}
	w.logged++
	return true, dropped
}

// logRefusal logs a refused request of kind, within the kind's allowance:
// the refusal, the route or host, and the client address. The caller passes
// only values that hold no secret: never a cookie, a form token, a code or
// a path, which may carry a card's or an invitation's token. Every value is
// passed through logValue, so a request cannot write a line of its own.
func (s *Server) logRefusal(kind string, r *http.Request, format string, args ...any) {
	ok, dropped := s.refusals.allow(kind, s.now())
	if !ok {
		return
	}
	for i, a := range args {
		if v, isString := a.(string); isString {
			args[i] = logValue(v)
		}
	}
	line := fmt.Sprintf("refused (%s): %s; client %s", kind, fmt.Sprintf(format, args...), logValue(clientIP(r)))
	if dropped > 0 {
		line += fmt.Sprintf(" (%d more refused in the minute before were not logged)", dropped)
	}
	log.Print(line)
}

// maxLogValue bounds a request value in the log, in bytes.
const maxLogValue = 120

// logValue is v as the log may carry it: control characters, line breaks
// included, become spaces (ASVS V16.4.1), and anything past maxLogValue
// bytes is cut and marked.
func logValue(v string) string {
	v = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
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
