package main

import (
	"bytes"
	"log"
	"os"
	"os/exec"
	"regexp"
	"testing"
	"time"
)

// Every process log line starts with its time in UTC, with the zone written
// out, whatever the process's own time zone (ASVS V16.2.2).
func TestLogTimesAreUTC(t *testing.T) {
	var b bytes.Buffer
	melbourne := time.FixedZone("AEDT", 11*3600)
	w := utcWriter{out: &b, now: func() time.Time { return time.Date(2026, 12, 6, 9, 30, 15, 0, melbourne) }}
	l := log.New(w, "", 0)
	l.Printf("sweep: removed %d", 3)
	if got, want := b.String(), "2026-12-05T22:30:15Z sweep: removed 3\n"; got != want {
		t.Errorf("line = %q, want %q", got, want)
	}

	// utcLog sets the standard logger the gateway writes through.
	b.Reset()
	flags, out := log.Flags(), log.Writer()
	t.Cleanup(func() { log.SetFlags(flags); log.SetOutput(out) })
	utcLog(&b)
	log.Print("started")
	if !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ started\n$`).MatchString(b.String()) {
		t.Errorf("line = %q, want an RFC 3339 UTC time and the message", b.String())
	}
}

// The gateway's own start writes its log in UTC: run main in a child
// process with no configuration, which fails and logs why.
func TestMainLogsInUTC(t *testing.T) {
	if os.Getenv("LOGTIME_RUN_MAIN") == "1" {
		os.Args = []string{"auth"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainLogsInUTC$")
	cmd.Env = []string{"LOGTIME_RUN_MAIN=1", "TZ=Australia/Melbourne"}
	out, _ := cmd.CombinedOutput()
	if !regexp.MustCompile(`(?m)^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ fatal: config: `).Match(out) {
		t.Errorf("output = %q, want a fatal line stamped in UTC", out)
	}
}
