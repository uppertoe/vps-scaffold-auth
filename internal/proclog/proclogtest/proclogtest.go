// Package proclogtest captures the process log in tests.
package proclogtest

import (
	"bytes"
	"encoding/json"
	"log"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/uppertoe/vps-scaffold-auth/internal/proclog"
)

// Buffer holds what the process log wrote. It is safe for concurrent use,
// since background work logs from its own goroutines.
type Buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

// String is every line written, as written.
func (b *Buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// Reset forgets what was written.
func (b *Buffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.b.Reset()
}

// Records is each line decoded from JSON. A line that is not a JSON object
// fails the test.
func (b *Buffer) Records(t testing.TB) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not a JSON object: %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

// Text is every record as "LEVEL msg key=value ...", one a line, in the
// order written, for tests that look for words. Values are as decoded from
// JSON, so a quotation mark in a value is a plain quotation mark here.
func (b *Buffer) Text(t testing.TB) string {
	t.Helper()
	var sb strings.Builder
	for _, m := range b.Records(t) {
		sb.WriteString(asString(m[slog.LevelKey]))
		sb.WriteByte(' ')
		sb.WriteString(asString(m[slog.MessageKey]))
		for _, k := range sortedKeys(m) {
			sb.WriteByte(' ')
			sb.WriteString(k)
			sb.WriteByte('=')
			sb.WriteString(asString(m[k]))
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	j, _ := json.Marshal(v)
	return string(j)
}

func sortedKeys(m map[string]any) []string {
	var ks []string
	for k := range m {
		switch k {
		case slog.TimeKey, slog.LevelKey, slog.MessageKey:
			continue
		}
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// Capture sends the process log to a new Buffer, in the gateway's own
// format, until the test ends.
func Capture(t testing.TB) *Buffer {
	t.Helper()
	b := &Buffer{}
	Into(t, b)
	return b
}

// Into sends the process log to w, in the gateway's own format, until the
// test ends.
func Into(t testing.TB, w interface{ Write([]byte) (int, error) }) {
	t.Helper()
	old, out, flags := slog.Default(), log.Writer(), log.Flags()
	proclog.Setup(w)
	t.Cleanup(func() {
		slog.SetDefault(old)
		// slog.SetDefault leaves the log package writing through the
		// handler it was last given, so its own output is put back too.
		log.SetOutput(out)
		log.SetFlags(flags)
	})
}
