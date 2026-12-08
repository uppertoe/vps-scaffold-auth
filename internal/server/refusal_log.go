// The log of refused requests (ASVS V16.3.2, V16.3.3 and V16.4.1).

package server

import (
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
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
		slog.Warn("refused ("+kind+"): more refusals were not logged", "unlogged", w.dropped, "unlogged_since", w.start.UTC().Format(time.RFC3339))
	}
}

// logRefusal logs a refused request of kind, within the kind's allowance:
// what was refused, as msg, with attrs (key and value pairs) naming the
// route or host, and the client address. The caller passes only values
// that hold no secret: never a cookie, a form token, a code or a path,
// which may carry a card's or an invitation's token. Every string value is
// passed through logValue, so a request cannot write a line of its own.
func (s *Server) logRefusal(kind string, r *http.Request, msg string, attrs ...any) {
	client := clientIP(r)
	ok, dropped, since := s.refusals.allow(kind, limitKey(client), s.now())
	if !ok {
		return
	}
	attrs = refusalAttrs(attrs)
	attrs = append(attrs, "client", logValue(client))
	if dropped > 0 {
		attrs = append(attrs, "unlogged", dropped, "unlogged_since", since.UTC().Format(time.RFC3339))
	}
	slog.Warn("refused ("+kind+"): "+msg, attrs...)
}

// refusalAttrs is attrs, given as key and value pairs or as slog.Attr
// values, mixed as slog allows, with every value that can carry text
// cleaned by logValue. A key without a value is kept as slog keeps it,
// under !BADKEY.
func refusalAttrs(attrs []any) []any {
	out := make([]any, 0, len(attrs))
	for i := 0; i < len(attrs); i++ {
		switch a := attrs[i].(type) {
		case slog.Attr:
			out = append(out, cleanRefusalAttr(a))
		case string:
			if i+1 == len(attrs) {
				out = append(out, slog.String("!BADKEY", logValue(a)))
				continue
			}
			out = append(out, cleanRefusalAttr(slog.Any(a, attrs[i+1])))
			i++
		default:
			out = append(out, cleanRefusalAttr(slog.Any("!BADKEY", a)))
		}
	}
	return out
}

// cleanRefusalAttr is a with a string, or any value that is not a number,
// a boolean, a time or a duration, formatted by proclog.Format, which
// never follows a cycle, and cleaned by logValue.
func cleanRefusalAttr(a slog.Attr) slog.Attr {
	switch v := a.Value.Resolve(); v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, logValue(v.String()))
	case slog.KindAny, slog.KindGroup:
		return slog.String(a.Key, logValue(proclog.Format(v.Any())))
	}
	return a
}

// maxLogValue bounds a request value in the log, in bytes.
const maxLogValue = logsafe.MaxValue

// logValue is v as the log may carry it: every character logsafe.Unsafe
// refuses, line breaks included, becomes a space (ASVS V16.4.1), and
// anything past maxLogValue bytes is cut and marked.
func logValue(v string) string { return logsafe.Value(demoRedact(v)) }

// logErr is err's message as the log may carry it, cleaned as logValue
// cleans a value but cut at logsafe.MaxError bytes, since an error may wrap
// a value from a request, the database or another server.
func logErr(err error) string { return logsafe.Err(err) }

// logList is vs joined with ", " for the log, each value cleaned by
// logValue, so a long list keeps every value.
func logList(vs []string) string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = logValue(v)
	}
	return strings.Join(out, ", ")
}

// route is the pattern that served r ("POST /invite/{token}"), never the
// path itself, which may carry a token.
func route(r *http.Request) string {
	if r.Pattern != "" {
		return r.Pattern
	}
	return r.Method
}
