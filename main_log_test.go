package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The gateway's own start writes its log as JSON lines with the time in
// UTC, whatever the process's time zone (ASVS V16.2.2, V16.2.4): run main
// in a child process with no configuration, which fails and logs why.
func TestMainLogsJSONInUTC(t *testing.T) {
	if os.Getenv("LOGTIME_RUN_MAIN") == "1" {
		os.Args = []string{"auth"}
		main()
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestMainLogsJSONInUTC$")
	cmd.Env = []string{"LOGTIME_RUN_MAIN=1", "TZ=Australia/Melbourne"}
	out, _ := cmd.CombinedOutput()
	var fatal map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "fatal" {
			fatal = m
		}
	}
	ts, _ := fatal["time"].(string)
	errText, _ := fatal["err"].(string)
	if fatal["level"] != "ERROR" || !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`).MatchString(ts) || !strings.HasPrefix(errText, "config: ") {
		t.Errorf("output = %q, want a JSON fatal line stamped in UTC", out)
	}
}
