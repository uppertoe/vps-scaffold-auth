// Package proclog is the gateway's one process logger (ASVS V16.2.4): each
// record is one line of JSON with its time in UTC as RFC 3339, its level,
// its message and its attributes, written through log/slog.
//
// Every string the handler writes passes through logsafe (ASVS V16.4.1):
// JSON escapes a line break, but a bidirectional control or a zero-width
// character would still disguise a value, so the handler makes each of them
// a space, and it cuts an attribute at logsafe.MaxError bytes. A caller
// still cleans a request's value with logsafe.Value, which cuts it shorter.
package proclog

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/logsafe"
)

// TimeFormat is how a record's time is written: RFC 3339 in UTC, to the
// millisecond, with the zone written out (2026-12-06T01:02:03.456Z).
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// StackKey is the attribute that carries a recovered panic's stack. The
// stack is the program's own, not a request's, so it is written whole, its
// line breaks escaped by JSON.
const StackKey = "stack"

// New returns a logger that writes JSON lines to out.
func New(out io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{ReplaceAttr: replace}))
}

// Setup makes New(out) the default logger, through which slog's functions
// and the log package's functions both write. It returns the logger.
func Setup(out io.Writer) *slog.Logger {
	l := New(out)
	slog.SetDefault(l)
	return l
}

// ErrorLog is a log.Logger for net/http's ErrorLog. Its lines are written
// as warnings through the default logger's handler, cut at
// logsafe.MaxError bytes, except a handler's recovered panic ("http: panic
// serving"), which is an error: its first line, with the panic's value, is
// the message, cut the same way, and the stack beneath it is the stack
// attribute.
func ErrorLog() *log.Logger {
	return log.New(errorLogWriter{}, "", 0)
}

type errorLogWriter struct{}

func (errorLogWriter) Write(p []byte) (int, error) {
	text := strings.TrimRight(string(p), "\n")
	first, rest, _ := strings.Cut(text, "\n")
	level := slog.LevelWarn
	var attrs []slog.Attr
	if strings.HasPrefix(first, "http: panic serving") {
		level = slog.LevelError
		if rest != "" {
			attrs = append(attrs, slog.String(StackKey, rest))
		}
	} else {
		first = text
	}
	slog.Default().LogAttrs(context.Background(), level, logsafe.Clip(first, logsafe.MaxError), attrs...)
	return len(p), nil
}

// replace writes the time in UTC and cleans every key and every value that
// can carry text: a string, an error, a fmt.Stringer, a list of strings,
// and any other value, which is formatted first. Numbers, booleans, times
// and durations carry no text and are written as they are.
func replace(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 {
		switch a.Key {
		case slog.TimeKey:
			if t, ok := a.Value.Any().(time.Time); ok {
				return slog.String(slog.TimeKey, t.UTC().Format(TimeFormat))
			}
			return a
		case slog.LevelKey:
			return a
		case slog.MessageKey:
			// The message is the program's own sentence, so it is cleaned
			// but never cut.
			return slog.String(a.Key, logsafe.Line(a.Value.String()))
		case StackKey:
			return a
		}
	}
	key := logsafe.Clip(a.Key, logsafe.MaxValue)
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(key, logsafe.Clip(a.Value.String(), logsafe.MaxError))
	case slog.KindAny:
		switch v := a.Value.Any().(type) {
		case error:
			return slog.String(key, logsafe.Err(v))
		case []string:
			out := make([]string, len(v))
			for i, s := range v {
				out[i] = logsafe.Value(s)
			}
			return slog.Any(key, out)
		default:
			// fmt.Sprint writes a fmt.Stringer through its String method
			// and a named string type as its text.
			return slog.String(key, logsafe.Clip(fmt.Sprint(v), logsafe.MaxError))
		}
	}
	if key != a.Key {
		return slog.Attr{Key: key, Value: a.Value}
	}
	return a
}

// levelWord finds the word that sets a Printf sentence's level: ERROR,
// WARNING or warning at the start of the sentence, or after a prefix of
// words ending in a colon ("config: WARNING: ..."), followed by a space or
// a colon.
var levelWord = regexp.MustCompile(`^((?:[A-Za-z0-9_ -]+: )?)(ERROR|WARNING|warning)(?::? |:?$)`)

// Printf logs a sentence formatted in the program's own words, for the
// start-up checks that take a printf-style logger. A sentence whose level
// word (levelWord) is ERROR is logged at error level, and one whose word is
// WARNING or warning at warning level, without the word; any other at info.
func Printf(format string, args ...any) {
	logSentence(slog.LevelInfo, fmt.Sprintf(format, args...))
}

// Errorf is Printf for a logger whose every sentence is an error, such as
// the lines the app-roles manifest's parser skips.
func Errorf(format string, args ...any) {
	logSentence(slog.LevelError, fmt.Sprintf(format, args...))
}

func logSentence(level slog.Level, msg string) {
	if m := levelWord.FindStringSubmatchIndex(msg); m != nil {
		word := msg[m[4]:m[5]]
		if word == "ERROR" {
			level = slog.LevelError
		} else if level < slog.LevelWarn {
			level = slog.LevelWarn
		}
		msg = msg[:m[3]] + msg[m[1]:]
	}
	slog.Log(context.Background(), level, msg)
}
