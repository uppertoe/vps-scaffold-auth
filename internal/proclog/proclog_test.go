package proclog_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
)

var utcTime = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`)

// decode reads one JSON line, failing the test if out holds anything else.
func decode(t *testing.T, out string) map[string]any {
	t.Helper()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("output = %q, want exactly one line", out)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("line %q is not JSON: %v", out, err)
	}
	return m
}

// Each record is one JSON object with its time in UTC as RFC 3339, its
// level, its message and its attributes (ASVS V16.2.4, V16.2.2).
func TestRecordShape(t *testing.T) {
	time.Local = time.FixedZone("AEDT", 11*3600)
	t.Cleanup(func() { time.Local = time.UTC })
	var b bytes.Buffer
	proclog.New(&b).Warn("send code", "email", "a@example.org", "count", 3, "err", errors.New("refused"))
	m := decode(t, b.String())
	ts, _ := m["time"].(string)
	if !utcTime.MatchString(ts) {
		t.Errorf("time = %q, want RFC 3339 in UTC", ts)
	}
	if parsed, err := time.Parse(time.RFC3339, ts); err != nil || time.Since(parsed) > time.Minute || time.Since(parsed) < -time.Minute {
		t.Errorf("time %q does not parse as RFC 3339 near now: %v", ts, err)
	}
	if m["level"] != "WARN" || m["msg"] != "send code" || m["email"] != "a@example.org" || m["count"] != 3.0 || m["err"] != "refused" {
		t.Errorf("record = %v", m)
	}
	if len(m) != 6 {
		t.Errorf("record has %d keys, want 6: %v", len(m), m)
	}
}

// No value can break the line, start one of its own or read in another
// order: JSON escapes line breaks, and the handler makes every character
// logsafe refuses a space and cuts a long attribute (ASVS V16.4.1).
func TestNoRawLineBreaksOrHiddenCharacters(t *testing.T) {
	var b bytes.Buffer
	l := proclog.New(&b)
	evil := "a\nb\r\nc\u2028d\u202ee\u200bf\x00g"
	l.Error("bad "+evil, "v", evil, "err", errors.New(evil), "list", []string{evil}, "long", strings.Repeat("x", 5000))
	m := decode(t, b.String())
	for _, k := range []string{"msg", "v", "err"} {
		s, _ := m[k].(string)
		if strings.ContainsAny(s, "\n\r\u2028\u202e\u200b\x00") || !strings.Contains(s, "a b  c d e f g") {
			t.Errorf("%s = %q, want the characters made spaces", k, s)
		}
	}
	if l, _ := m["list"].([]any); len(l) != 1 || l[0] != "a b  c d e f g" {
		t.Errorf("list = %v", m["list"])
	}
	if s, _ := m["long"].(string); len(s) > logsafe.MaxError+len("…") || !strings.HasSuffix(s, "…") {
		t.Errorf("long attribute is %d bytes, want cut at %d", len(s), logsafe.MaxError)
	}
	for _, r := range b.String() {
		if logsafe.Unsafe(r) && r != '\n' {
			t.Errorf("the line holds U+%04X", r)
		}
	}
}

// A message is cleaned but not cut, and the stack keeps its lines, escaped.
func TestMessageAndStackAreWhole(t *testing.T) {
	var b bytes.Buffer
	long := strings.Repeat("m", 2*logsafe.MaxError)
	stack := "goroutine 1 [running]:\nmain.main()\n"
	proclog.New(&b).Error(long, proclog.StackKey, stack)
	m := decode(t, b.String())
	if m["msg"] != long || m[proclog.StackKey] != stack {
		t.Errorf("msg is %d bytes, stack = %q", len(m["msg"].(string)), m[proclog.StackKey])
	}
}

// Setup makes the JSON logger the one the log package writes through too,
// and ErrorLog writes net/http's lines as warnings.
func TestLogPackageAndErrorLogWriteJSON(t *testing.T) {
	b := proclogtest.Capture(t)
	log.Printf("from %s", "log")
	proclog.ErrorLog().Printf("http: TLS handshake error from 192.0.2.1:5\n")
	proclog.ErrorLog().Printf("http: panic serving 192.0.2.1:5: %s\ngoroutine 7 [running]:\nmain.handler()\n", strings.Repeat("v", 1000))
	recs := b.Records(t)
	if len(recs) != 3 {
		t.Fatalf("records = %v", recs)
	}
	if p := recs[2]; p["level"] != "ERROR" || !strings.HasPrefix(p["msg"].(string), "http: panic serving 192.0.2.1:5: vvv") ||
		len(p["msg"].(string)) > logsafe.MaxError+len("…") || p["stack"] != "goroutine 7 [running]:\nmain.handler()" {
		t.Errorf("panic record = %v, want an error, its value cut, its stack apart", p)
	}
	if len(recs) != 3 || recs[0]["msg"] != "from log" || recs[0]["level"] != "INFO" ||
		recs[1]["msg"] != "http: TLS handshake error from 192.0.2.1:5" || recs[1]["level"] != "WARN" {
		t.Errorf("records = %v", recs)
	}
}

// Printf takes the level from the sentence's first word.
func TestPrintfLevels(t *testing.T) {
	b := proclogtest.Capture(t)
	proclog.Printf("ERROR member readers: %q", "x")
	proclog.Printf("WARNING: app roles: %d", 2)
	proclog.Printf("warning: authz: none")
	proclog.Printf("app roles: line %d", 3)
	proclog.Printf("ERRORS are words too")
	proclog.Printf("config: WARNING: %s", "retired")
	proclog.Printf("app roles: ERROR line %d", 4)
	proclog.Errorf("app roles: line %d: bad", 5)
	proclog.Errorf("WARNING: still an error")
	want := []struct{ level, msg string }{
		{"ERROR", `member readers: "x"`},
		{"WARN", "app roles: 2"},
		{"WARN", "authz: none"},
		{"INFO", "app roles: line 3"},
		{"INFO", "ERRORS are words too"},
		{"WARN", "config: retired"},
		{"ERROR", "app roles: line 4"},
		{"ERROR", "app roles: line 5: bad"},
		{"ERROR", "still an error"},
	}
	recs := b.Records(t)
	if len(recs) != len(want) {
		t.Fatalf("records = %v", recs)
	}
	for i, w := range want {
		if recs[i]["level"] != w.level || recs[i]["msg"] != w.msg {
			t.Errorf("record %d = %v, want %s %q", i, recs[i], w.level, w.msg)
		}
	}
}

type label string

type shown struct{ s string }

func (v shown) String() string { return v.s }

// Every value that can carry text is cleaned, whatever its type: a
// fmt.Stringer, a named string type, any other value once formatted, and
// the attribute's key.
func TestEveryTextValueIsCleaned(t *testing.T) {
	var b bytes.Buffer
	evil := "x\ny\u202ez"
	proclog.New(&b).Info("m", "stringer", shown{evil}, "named", label(evil), "slice", []any{evil}, "k\u202e\ney", 1, slog.Group("g", "inner", evil))
	m := decode(t, b.String())
	for _, k := range []string{"stringer", "named"} {
		if m[k] != "x y z" {
			t.Errorf("%s = %q, want it cleaned", k, m[k])
		}
	}
	// A slice is written as JSON, which escapes the line break.
	if m["slice"] != `["x\ny z"]` {
		t.Errorf("slice = %q, want it formatted as JSON and cleaned", m["slice"])
	}
	if m["k  ey"] != 1.0 {
		t.Errorf("record = %v, want the key cleaned", m)
	}
	if g, _ := m["g"].(map[string]any); g["inner"] != "x y z" {
		t.Errorf("group = %v, want its value cleaned", m["g"])
	}
}

// A map or slice that refers to itself is written by its type, without
// following the cycle, which would overflow the stack and end the process.
func TestSelfReferentialValuesDoNotCrash(t *testing.T) {
	var b bytes.Buffer
	m := map[string]any{}
	m["m"] = m
	sl := []any{nil}
	sl[0] = sl
	type node struct{ Next *node }
	n := &node{}
	n.Next = n
	proclog.New(&b).Info("cycles", "map", m, "slice", sl, "pointer", n)
	rec := decode(t, b.String())
	if rec["map"] != "map[string]interface {}" || rec["slice"] != "[]interface {}" || !strings.HasSuffix(rec["pointer"].(string), "node") {
		t.Errorf("record = %v, want each value written by its type", rec)
	}
	if got := proclog.Format(map[string]int{"a": 1}); got != `{"a":1}` {
		t.Errorf("Format of a plain map = %q", got)
	}
}

// A handler's panic whose value holds a line break keeps the whole value in
// the cleaned and cut message, and the stack, which begins where Go's
// stack begins, is stripped of disguising characters but keeps its lines.
func TestHTTPPanicValueStaysInTheMessage(t *testing.T) {
	b := proclogtest.Capture(t)
	proclog.ErrorLog().Printf("http: panic serving 192.0.2.1:5: boom\nFORGED \u202e\ngoroutine 7 [running]:\nmain.h\u202e()\n")
	recs := b.Records(t)
	if len(recs) != 1 {
		t.Fatalf("records = %v", recs)
	}
	r := recs[0]
	if r["level"] != "ERROR" || r["msg"] != "http: panic serving 192.0.2.1:5: boom FORGED  " {
		t.Errorf("msg = %q, want the whole panic value, cleaned", r["msg"])
	}
	if r["stack"] != "goroutine 7 [running]:\nmain.h ()" {
		t.Errorf("stack = %q, want Go's stack with its lines, stripped", r["stack"])
	}
}
