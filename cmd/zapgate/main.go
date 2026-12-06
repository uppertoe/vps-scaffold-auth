// Command zapgate judges ZAP's reports for scripts/zap.sh. It reads the
// triage file (security/zap/rules.tsv) and one or more reports in ZAP's
// traditional JSON format, prints every alert with its risk and triage, and
// exits 1 when the scan fails:
//
//   - a High alert fails unless the triage file lists it by its plugin ID
//     with a method, a URL pattern and a parameter, and every instance
//     matches all three; an entry that leaves any of them out never
//     triages a High;
//   - a Medium alert fails unless the triage file lists it;
//   - Low and Informational alerts are printed and never fail.
//
// Each line of the triage file has four fields separated by TABs: an alert
// reference (such as 10038-1) or a plugin ID (such as 10038); IGNORE or WARN;
// the scope; and the reason. The scope is * for every URL, or a regular
// expression that every instance's URL must match in full, optionally
// preceded by a method and followed by param=NAME, separated by spaces:
//
//	POST https://auth\.e2e\.test/admin/apps/[^/]+/review param=roles
//
// A line without a reason is refused, so nothing is triaged unexplained, and
// an alert with an instance outside the scope is judged as though it were not
// listed. Lines starting with # are comments.
//
//	go run ./cmd/zapgate -rules security/zap/rules.tsv report.json...
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type rule struct {
	id, action, reason string
	method, param      string         // "" for any
	scope              *regexp.Regexp // nil for every URL
	used               bool
}

type instance struct {
	URI    string `json:"uri"`
	Method string `json:"method"`
	Param  string `json:"param"`
}

// covers reports whether every instance of the alert is within the scope.
func (ru *rule) covers(ins []instance) bool {
	for _, in := range ins {
		if ru.scope != nil && !ru.scope.MatchString(in.URI) ||
			ru.method != "" && in.Method != ru.method ||
			ru.param != "" && in.Param != ru.param {
			return false
		}
	}
	return true
}

// narrow reports whether the entry may triage a High alert from pluginID: it
// must name that plugin ID exactly, a method, a URL pattern and a parameter.
func (ru *rule) narrow(pluginID string) bool {
	return ru.id == pluginID && ru.method != "" && ru.scope != nil && ru.param != ""
}

// report is the part of ZAP's traditional JSON report the gate reads.
type report struct {
	Site []struct {
		Name   string `json:"@name"`
		Alerts []struct {
			PluginID  string     `json:"pluginid"`
			AlertRef  string     `json:"alertRef"`
			Alert     string     `json:"alert"`
			RiskCode  string     `json:"riskcode"`
			Count     string     `json:"count"`
			Instances []instance `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

var riskName = map[int]string{3: "High", 2: "Medium", 1: "Low", 0: "Informational"}

func main() {
	rulesPath := flag.String("rules", "security/zap/rules.tsv", "the triage file")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "zapgate: name at least one report")
		os.Exit(2)
	}
	f, err := os.Open(*rulesPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "zapgate:", err)
		os.Exit(2)
	}
	rules, err := parseRules(f)
	f.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "zapgate: %s: %v\n", *rulesPath, err)
		os.Exit(2)
	}
	failed := false
	for _, path := range flag.Args() {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "zapgate:", err)
			os.Exit(2)
		}
		var r report
		if err := json.Unmarshal(data, &r); err != nil {
			fmt.Fprintf(os.Stderr, "zapgate: %s: %v\n", path, err)
			os.Exit(2)
		}
		fmt.Printf("== %s\n", path)
		if judge(os.Stdout, r, rules) {
			failed = true
		}
	}
	var unused []string
	for id, ru := range rules {
		if !ru.used {
			unused = append(unused, id)
		}
	}
	sort.Strings(unused)
	for _, id := range unused {
		fmt.Printf("note: the triage entry %s matched no alert in these reports\n", id)
	}
	if failed {
		fmt.Println("zapgate: FAIL: a High or Medium alert not triaged in", *rulesPath)
		os.Exit(1)
	}
	fmt.Println("zapgate: pass")
}

func parseRules(r io.Reader) (map[string]*rule, error) {
	rules := map[string]*rule{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.SplitN(line, "\t", 4)
		if len(f) < 4 || strings.TrimSpace(f[3]) == "" {
			return nil, fmt.Errorf("line %d: want ID, IGNORE or WARN, scope and reason, separated by TABs", n)
		}
		id, action := strings.TrimSpace(f[0]), strings.TrimSpace(f[1])
		if action != "IGNORE" && action != "WARN" {
			return nil, fmt.Errorf("line %d: the action is %q, want IGNORE or WARN", n, action)
		}
		if _, dup := rules[id]; dup {
			return nil, fmt.Errorf("line %d: %s is listed twice", n, id)
		}
		ru := &rule{id: id, action: action, reason: strings.TrimSpace(f[3])}
		if err := ru.parseScope(strings.Fields(f[2])); err != nil {
			return nil, fmt.Errorf("line %d: the scope: %v", n, err)
		}
		rules[id] = ru
	}
	return rules, sc.Err()
}

// parseScope reads "*" or "[METHOD] URL-REGEX [param=NAME]".
func (ru *rule) parseScope(f []string) error {
	if len(f) == 1 && f[0] == "*" {
		return nil
	}
	if len(f) > 0 && isMethod(f[0]) {
		ru.method, f = f[0], f[1:]
	}
	if n := len(f); n > 0 && strings.HasPrefix(f[n-1], "param=") {
		ru.param, f = strings.TrimPrefix(f[n-1], "param="), f[:n-1]
		if ru.param == "" {
			return fmt.Errorf("param= names no parameter")
		}
	}
	if len(f) != 1 || f[0] == "*" {
		return fmt.Errorf("want *, or [METHOD] URL-REGEX [param=NAME]")
	}
	re, err := regexp.Compile("^(?:" + f[0] + ")$")
	if err != nil {
		return err
	}
	ru.scope = re
	return nil
}

func isMethod(s string) bool {
	switch s {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// judge prints each alert of one report and reports whether any fails.
func judge(w io.Writer, r report, rules map[string]*rule) bool {
	failed := false
	for _, site := range r.Site {
		for _, a := range site.Alerts {
			risk, err := strconv.Atoi(a.RiskCode)
			if err != nil {
				risk = 3 // an unreadable risk is treated as the worst
			}
			ru := rules[a.AlertRef]
			if ru == nil {
				ru = rules[a.PluginID]
			}
			if ru != nil {
				ru.used = true
				if !ru.covers(a.Instances) {
					fmt.Fprintf(w, "       an instance is outside the scope of the triage entry %s\n", ru.id)
					ru = nil
				}
			}
			if ru != nil && risk >= 3 && !ru.narrow(a.PluginID) {
				fmt.Fprintf(w, "       the entry %s cannot triage a High: it must name the plugin ID, a method, a URL pattern and a parameter\n", ru.id)
				ru = nil
			}
			verdict := "report"
			switch {
			case risk >= 2 && ru == nil:
				verdict = "FAIL"
			case ru != nil:
				verdict = ru.action
			}
			if verdict == "FAIL" {
				failed = true
			}
			ref := a.AlertRef
			if ref == "" {
				ref = a.PluginID
			}
			fmt.Fprintf(w, "%-6s %-13s %-8s %s (%s, %s instances)\n", verdict, riskName[risk], ref, a.Alert, site.Name, a.Count)
			if ru != nil && verdict != "FAIL" {
				fmt.Fprintf(w, "       triaged: %s\n", ru.reason)
			}
			if verdict == "FAIL" {
				for i, in := range a.Instances {
					if i == 5 {
						fmt.Fprintf(w, "       ... and %d more\n", len(a.Instances)-5)
						break
					}
					fmt.Fprintf(w, "       %s %s %s\n", in.Method, in.URI, in.Param)
				}
			}
		}
	}
	return failed
}
