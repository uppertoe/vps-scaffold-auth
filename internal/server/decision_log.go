// The decision log: one line for every /verify decision (ASVS V16.3.2 at
// Level 3), when LOG_DECISIONS=all.

package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/policy"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
	"github.com/uppertoe/vps-scaffold-auth/internal/safego"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
)

// decisionBuffer is how many decisions wait for the writer. /verify never
// waits for it: a decision that finds the buffer full is counted, and the
// count is logged, rather than written. At 160 bytes a decision, a full
// buffer holds about 650 KiB, and at 50,000 decisions a second it fills in
// 80 ms, more than three of the writer's rounds.
const decisionBuffer = 4096

// decisionRound is how often the writer takes what is queued. Taking it in
// rounds, rather than waking for each decision, keeps the writer from
// competing with /verify for a single CPU at every request.
const decisionRound = 25 * time.Millisecond

// decisionBatch is how many decisions the writer formats before it writes
// them to the log in one write.
const decisionBatch = 256

// decisionRoundMax is the most decisions the writer takes in one round, so
// that under a sustained flood it still yields the CPU between rounds and
// still reports what the full buffer left out. At one round every 25 ms it
// writes up to 80,000 decisions a second, more than /verify answers on one
// CPU.
const decisionRoundMax = 8 * decisionBatch

// decisionDropReport is how often, at most, the writer logs the count of
// decisions the full buffer left out.
const decisionDropReport = time.Second

// The readers a decision names: a session's kind, or anonymous for a
// request with no session.
const (
	readerPerson    = "person"
	readerMember    = "member"
	readerGuest     = "guest"
	readerCard      = "card"
	readerAnonymous = "anonymous"
)

// The reasons a decision gives. An admission is by a role the reader holds
// or by the network the client is inside; a refusal names why.
const (
	reasonRole        = policy.ReasonRole        // admitted by a role the reader holds
	reasonNetwork     = policy.ReasonNetwork     // admitted by a role given to the client's network
	reasonSignIn      = policy.ReasonSignIn      // no session, or one that has ended: sent to sign in
	reasonNoRole      = policy.ReasonNoRole      // signed in, but no role admits them
	reasonGuard       = policy.ReasonGuard       // a guard the app roles manifest does not allow
	reasonDotSegment  = policy.ReasonDotSegment  // a guarded path with a dot segment
	reasonNoApp       = policy.ReasonNoApp       // a guard that names no app
	reasonPersonOnly  = policy.ReasonPersonOnly  // a card at a guard that admits only a person
	reasonUnknownKind = policy.ReasonUnknownKind // a session of a kind this build does not know
	reasonWithdrawn   = "withdrawn"              // the policy no longer admits the session's person
	reasonUnavailable = policy.ReasonUnavailable // the role data or the database cannot be read: 503
	reasonNoAccess    = "no_access"              // sent to the denial page for another reason
)

// decision is one /verify decision as the writer needs it. The subject and
// the client's headers are hashed and parsed by the writer, off /verify.
type decision struct {
	at                       time.Time
	allow                    bool
	app, role, reader        string
	subject, reason          string
	forwardedFor, remoteAddr string
}

// decisionLog writes decisions from a bounded buffer on a goroutine of its
// own, so /verify never waits for the log.
type decisionLog struct {
	ch      chan decision
	dropped atomic.Uint64
	closed  atomic.Bool
	key     []byte
	out     io.Writer

	stop chan struct{}
	done chan struct{}
	once sync.Once
}

// newDecisionLog starts a decision log writing to out. Its subject hashes
// are keyed by key.
func newDecisionLog(key []byte, out io.Writer) *decisionLog {
	d := &decisionLog{
		ch:   make(chan decision, decisionBuffer),
		key:  key,
		out:  out,
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	safego.Go("decision log", func() {
		defer close(d.done)
		// A panic in one round is logged and the writer carries on, so a
		// fault never leaves decisions waiting.
		for safego.Run("decision log round", d.loop) {
		}
	})
	return d
}

// subjectKey is the decision log's key for subject hashes, derived from
// the session secret and separated from every other use of it.
func subjectKey(secret []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("vps-auth decision-log subject key v1"))
	return m.Sum(nil)
}

// add queues x, or counts it when the buffer is full or the log has been
// closed. It never blocks.
func (d *decisionLog) add(x decision) {
	if d.closed.Load() {
		d.dropped.Add(1)
		return
	}
	select {
	case d.ch <- x:
	default:
		d.dropped.Add(1)
	}
}

// close writes what is queued and the count of decisions left out, and
// stops the writer. A decision added while it closes is counted in that
// last report; one added after the report is counted but never logged,
// since by then the gateway is stopping.
func (d *decisionLog) close() {
	d.once.Do(func() {
		d.closed.Store(true)
		close(d.stop)
	})
	<-d.done
}

// loop writes decisions until close. It returns when stopped; a panic ends
// only the round.
func (d *decisionLog) loop() {
	var buf bytes.Buffer
	f := decisionFormatter{h: proclog.New(&buf).Handler(), mac: hmac.New(sha256.New, d.key)}
	tick := time.NewTicker(decisionRound)
	defer tick.Stop()
	reported := time.Now()
	for {
		select {
		case <-tick.C:
			d.drain(&f, &buf, decisionRoundMax)
			if time.Since(reported) >= decisionDropReport {
				d.reportDropped()
				reported = time.Now()
			}
		case <-d.stop:
			d.drain(&f, &buf, 2*decisionBuffer)
			d.reportDropped()
			return
		}
	}
}

// drain formats up to max queued decisions, writing them decisionBatch at
// a time.
func (d *decisionLog) drain(f *decisionFormatter, buf *bytes.Buffer, max int) {
	for n := 0; n < max; n++ {
		select {
		case x := <-d.ch:
			f.format(x)
			if n%decisionBatch == decisionBatch-1 {
				d.flush(buf)
			}
			continue
		default:
		}
		break
	}
	d.flush(buf)
}

// flush writes the formatted decisions in one write, so that they reach
// the log as whole lines.
func (d *decisionLog) flush(buf *bytes.Buffer) {
	if buf.Len() > 0 {
		_, _ = d.out.Write(buf.Bytes())
		buf.Reset()
	}
}

// reportDropped logs how many decisions the full buffer left out since the
// last report, if any.
func (d *decisionLog) reportDropped() {
	if n := d.dropped.Swap(0); n > 0 {
		slog.Warn("decisions not logged: the decision log's buffer was full", "count", n)
	}
}

// decisionFormatter formats decisions on the writer's goroutine. Its MAC
// is reused for every subject, so a decision costs no new hash.
type decisionFormatter struct {
	h   slog.Handler
	mac hash.Hash
	sum []byte
}

// format writes x as one JSON line through the handler.
func (f *decisionFormatter) format(x decision) {
	verdict := "deny"
	if x.allow {
		verdict = "allow"
	}
	r := slog.NewRecord(x.at, slog.LevelInfo, "decision", 0)
	r.AddAttrs(
		slog.String("decision", verdict),
		slog.String("app", logValue(x.app)),
		slog.String("role", logValue(x.role)),
		slog.String("reader", x.reader),
		slog.String("subject", f.subjectHash(x.subject)),
		slog.String("reason", x.reason),
		slog.String("client", logValue(clientIPFrom(x.forwardedFor, x.remoteAddr))),
	)
	_ = f.h.Handle(context.Background(), r)
}

// subjectHash names a reader without naming them: the first 64 bits of an
// HMAC of their address, or of a card's label, under a key derived from
// the session secret. The same subject has the same hash for as long as
// the secret is unchanged, so one subject's decisions can be followed
// through the log, but a decision record never holds an address. The hash
// is a pseudonym: another record in the log, such as a refusal that
// carries the address (logRefusal), can link it to a person. A request
// with no session has no subject, written as "".
func (f *decisionFormatter) subjectHash(subject string) string {
	if subject == "" {
		return ""
	}
	f.mac.Reset()
	f.mac.Write([]byte(subject))
	f.sum = f.mac.Sum(f.sum[:0])
	return hex.EncodeToString(f.sum[:8])
}

// decisionWriter is /verify's response writer while the decision log is
// on: it keeps the status and what the handlers noted about the decision.
type decisionWriter struct {
	http.ResponseWriter
	status         int
	reader, reason string
}

func (w *decisionWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *decisionWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the writer beneath.
func (w *decisionWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// noteReason records why /verify decided as it did. The first reason noted
// is kept, so a specific reason given before a generic redirect stands. It
// does nothing while the decision log is off.
func noteReason(w http.ResponseWriter, reason string) {
	if dw, ok := w.(*decisionWriter); ok && dw.reason == "" {
		dw.reason = reason
	}
}

// noteReader records the reader's kind from its session.
func noteReader(w http.ResponseWriter, id *session.Identity) {
	dw, ok := w.(*decisionWriter)
	if !ok {
		return
	}
	switch id.Kind {
	case "":
		dw.reader = readerPerson
	case session.KindMember:
		dw.reader = readerMember
	case session.KindGuest:
		dw.reader = readerGuest
	case session.KindBreakGlass:
		dw.reader = readerCard
	default:
		dw.reader = logValue(id.Kind)
	}
}

// logDecision queues the decision /verify has just written.
func (s *Server) logDecision(w *decisionWriter, r *http.Request, subject string, at time.Time) {
	allow := w.status >= 200 && w.status < 300
	reason := w.reason
	if reason == "" {
		switch {
		case allow:
			reason = reasonRole
		case w.status == http.StatusServiceUnavailable:
			reason = reasonUnavailable
		default:
			reason = reasonNoAccess
		}
	}
	reader := w.reader
	if reader == "" {
		reader = readerAnonymous
	}
	app := strings.TrimSpace(r.Header.Get(headerApp))
	role := strings.TrimSpace(r.Header.Get(headerRole))
	if role == "" && app != "" {
		role = roles.UserRole
	}
	s.decisions.add(decision{
		at: at, allow: allow, app: app, role: role, reader: reader,
		subject: subject, reason: reason,
		forwardedFor: r.Header.Get("X-Forwarded-For"), remoteAddr: r.RemoteAddr,
	})
}

// FlushDecisions writes the decisions still queued and stops the decision
// log. The gateway calls it as it shuts down.
func (s *Server) FlushDecisions() {
	if s.decisions != nil {
		s.decisions.close()
	}
}
