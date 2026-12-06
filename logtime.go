package main

import (
	"io"
	"log"
	"time"
)

// utcLog makes every line of the process log start with its time in UTC,
// as RFC 3339 with the zone written out (2026-12-06T01:02:03Z), rather than
// the log package's default local time with no zone (ASVS V16.2.2). The rest
// of each line is unchanged.
func utcLog(out io.Writer) {
	log.SetFlags(0)
	log.SetOutput(utcWriter{out: out, now: time.Now})
}

// utcWriter prefixes each write with the time. The log package makes one
// write per line, under its own lock, so the prefix and the line it belongs
// to are never split.
type utcWriter struct {
	out io.Writer
	now func() time.Time
}

func (w utcWriter) Write(p []byte) (int, error) {
	line := make([]byte, 0, len(time.RFC3339)+1+len(p))
	line = w.now().UTC().AppendFormat(line, time.RFC3339)
	line = append(line, ' ')
	line = append(line, p...)
	if _, err := w.out.Write(line); err != nil {
		return 0, err
	}
	return len(p), nil
}
