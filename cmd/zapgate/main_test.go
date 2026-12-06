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

const testRules = "# comment\n" +
	"10038-1\tWARN\t*\tunderstood\n" +
	"90004\tIGNORE\t*\tunderstood\n" +
	"10202\tIGNORE\thttps://auth\\.e2e\\.test/login.*\tunderstood\n" +
	"40018\tIGNORE\tPOST https://auth\\.e2e\\.test/admin/apps/[^/]+/review param=roles\tunderstood\n" +
	"40012\tIGNORE\thttps://auth\\.e2e\\.test/admin/.*\tno method or parameter\n" +
	"40014\tIGNORE\tPOST https://auth\\.e2e\\.test/admin/.*\tno parameter\n" +
	"40026-1\tIGNORE\tPOST https://auth\\.e2e\\.test/admin/.* param=q\tnamed by reference, not plugin ID\n"

func TestGate(t *testing.T) {
	rules, err := parseRules(strings.NewReader(testRules))
	if err != nil {
		t.Fatal(err)
	}
	review := `"instances":[{"method":"POST","uri":"https://auth.e2e.test/admin/apps/e2e-app/review","param":"roles"}]`
	for _, tc := range []struct {
		name, alerts string
		fail         bool
	}{
		{"a High fails when listed for every URL", `{"pluginid":"90004","riskcode":"3"}`, true},
		{"an unlisted High fails", `{"pluginid":"40019","riskcode":"3",` + review + `}`, true},
		{"a High listed by plugin, method, URL and parameter passes", `{"pluginid":"40018","alertRef":"40018","riskcode":"3",` + review + `}`, false},
		{"a High on another parameter fails", `{"pluginid":"40018","riskcode":"3","instances":[{"method":"POST","uri":"https://auth.e2e.test/admin/apps/e2e-app/review","param":"take"}]}`, true},
		{"a High on another method fails", `{"pluginid":"40018","riskcode":"3","instances":[{"method":"GET","uri":"https://auth.e2e.test/admin/apps/e2e-app/review","param":"roles"}]}`, true},
		{"a High on another URL fails", `{"pluginid":"40018","riskcode":"3","instances":[{"method":"POST","uri":"https://auth.e2e.test/admin/apps/e2e-app/save","param":"roles"}]}`, true},
		{"a High with one instance outside the scope fails", `{"pluginid":"40018","riskcode":"3","instances":[{"method":"POST","uri":"https://auth.e2e.test/admin/apps/e2e-app/review","param":"roles"},{"method":"POST","uri":"https://auth.e2e.test/admin/groups","param":"roles"}]}`, true},
		{"a High entry without a method or parameter is refused", `{"pluginid":"40012","riskcode":"3","instances":[{"method":"POST","uri":"https://auth.e2e.test/admin/x","param":"q"}]}`, true},
		{"a High entry without a parameter is refused", `{"pluginid":"40014","riskcode":"3","instances":[{"method":"POST","uri":"https://auth.e2e.test/admin/x","param":"q"}]}`, true},
		{"a High entry by alert reference is refused", `{"pluginid":"40026","alertRef":"40026-1","riskcode":"3","instances":[{"method":"POST","uri":"https://auth.e2e.test/admin/x","param":"q"}]}`, true},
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

func TestRulesAreRefused(t *testing.T) {
	for _, bad := range []string{
		"10038\tIGNORE\t*\n",                    // no reason
		"10038\tIGNORE\t*\t  \n",                // blank reason
		"10038\tIGNORE\treason\n",               // no scope
		"10038\tFAIL\t*\treason\n",              // unknown action
		"10038\tWARN\t(\treason\n",              // bad pattern
		"10038\tWARN\tPOST * param=x\treason\n", // * with a method
		"10038\tWARN\tPOST param=x\treason\n",   // no URL pattern
		"10038\tWARN\tPOST https://a/ param=\treason\n",
		"1\tWARN\t*\ta\n1\tWARN\t*\tb\n", // listed twice
	} {
		if _, err := parseRules(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
