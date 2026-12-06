package main

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func reportOf(t *testing.T, alerts string) report {
	t.Helper()
	var r report
	if err := json.Unmarshal([]byte(`{"site":[{"@name":"https://auth.e2e.test","alerts":[`+alerts+`]}]}`), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestGate(t *testing.T) {
	rules, err := parseRules(strings.NewReader("# comment\n10038-1\tWARN\t*\tunderstood\n90004\tIGNORE\t*\tunderstood\n10202\tIGNORE\thttps://auth\\.e2e\\.test/login.*\tunderstood\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, alerts string
		fail         bool
	}{
		{"a High fails even when listed", `{"pluginid":"90004","riskcode":"3"}`, true},
		{"an untriaged Medium fails", `{"pluginid":"10020","alertRef":"10020-1","riskcode":"2"}`, true},
		{"a Medium triaged by its reference passes", `{"pluginid":"10038","alertRef":"10038-1","riskcode":"2"}`, false},
		{"a Medium triaged by its plugin passes", `{"pluginid":"90004","alertRef":"90004-2","riskcode":"2"}`, false},
		{"another reference of a listed plugin is not triaged", `{"pluginid":"10038","alertRef":"10038-2","riskcode":"2"}`, true},
		{"a Low passes untriaged", `{"pluginid":"10021","riskcode":"1"}`, false},
		{"a Medium within its scope passes", `{"pluginid":"10202","riskcode":"2","instances":[{"uri":"https://auth.e2e.test/login?rd=x"}]}`, false},
		{"a Medium with an instance outside its scope fails", `{"pluginid":"10202","riskcode":"2","instances":[{"uri":"https://auth.e2e.test/login"},{"uri":"https://auth.e2e.test/admin/"}]}`, true},
		{"an unreadable risk fails", `{"pluginid":"1","riskcode":"x"}`, true},
	} {
		if got := judge(io.Discard, reportOf(t, tc.alerts), rules); got != tc.fail {
			t.Errorf("%s: failed=%v, want %v", tc.name, got, tc.fail)
		}
	}
}

func TestRulesNeedAReason(t *testing.T) {
	for _, bad := range []string{"10038\tIGNORE\t*\n", "10038\tIGNORE\t*\t  \n", "10038\tIGNORE\treason\n", "10038\tFAIL\t*\treason\n", "10038\tWARN\t(\treason\n", "1\tWARN\t*\ta\n1\tWARN\t*\tb\n"} {
		if _, err := parseRules(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
