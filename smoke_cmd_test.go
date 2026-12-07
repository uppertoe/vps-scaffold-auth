package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// gatewayAnswering is a stand-in gateway on loopback that answers
// /smoke-session with status and body, and records what it was asked.
func gatewayAnswering(t *testing.T, status int, body string) (addr string, asked *[]*http.Request) {
	t.Helper()
	var got []*http.Request
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r)
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	return strings.TrimPrefix(ts.URL, "http://"), &got
}

// -smoke-session posts to the gateway on loopback, with no forwarding
// header, and prints the answer as one line of JSON with exactly the four
// fields.
func TestSmokeSessionCommandPrintsTheAnswer(t *testing.T) {
	addr, asked := gatewayAnswering(t, http.StatusOK,
		`{"cookie":"__Secure-vps_auth_session","value":"tok","expires":"2026-12-07T09:02:00Z","public_url":"https://auth.example.org"}`)
	var out, errs bytes.Buffer
	if code := runSmokeSession(addr, &out, &errs); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errs.String())
	}
	if len(*asked) != 1 || (*asked)[0].Method != http.MethodPost || (*asked)[0].URL.Path != "/smoke-session" {
		t.Fatalf("asked %v", *asked)
	}
	for k := range (*asked)[0].Header {
		if strings.HasPrefix(k, "X-Forwarded") || k == "Forwarded" {
			t.Errorf("the command sent %s", k)
		}
	}
	if strings.Count(out.String(), "\n") != 1 || !strings.HasSuffix(out.String(), "\n") {
		t.Errorf("output %q is not one line", out.String())
	}
	var got map[string]string
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"cookie": "__Secure-vps_auth_session", "value": "tok", "expires": "2026-12-07T09:02:00Z", "public_url": "https://auth.example.org"}
	if len(got) != len(want) {
		t.Errorf("fields %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if errs.Len() != 0 {
		t.Errorf("stderr %q", errs.String())
	}
}

// A listen address with no host (":8080") is dialled on 127.0.0.1.
func TestSmokeSessionURL(t *testing.T) {
	for addr, want := range map[string]string{
		"":               "http://127.0.0.1:8080/smoke-session",
		":8080":          "http://127.0.0.1:8080/smoke-session",
		"127.0.0.1:9000": "http://127.0.0.1:9000/smoke-session",
	} {
		if got := localURL(addr, "/smoke-session"); got != want {
			t.Errorf("localURL(%q) = %q, want %q", addr, got, want)
		}
	}
}

// Each failure exits 1 with one line on stderr and nothing on stdout.
func TestSmokeSessionCommandFailures(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	refused, _ := gatewayAnswering(t, http.StatusNotFound, "404 page not found")
	failed, _ := gatewayAnswering(t, http.StatusInternalServerError, "")
	garbled, _ := gatewayAnswering(t, http.StatusOK, "<html>")
	empty, _ := gatewayAnswering(t, http.StatusOK, `{"cookie":"vps_auth_session"}`)
	for name, c := range map[string]struct{ addr, want string }{
		"nothing listening": {closed, "did not answer"},
		"refused":           {refused, "refused"},
		"not saved":         {failed, "could not save"},
		"garbled":           {garbled, "cannot read"},
		"incomplete":        {empty, "cannot read"},
	} {
		var out, errs bytes.Buffer
		if code := runSmokeSession(c.addr, &out, &errs); code != 1 {
			t.Errorf("%s: exit %d, want 1", name, code)
		}
		if out.Len() != 0 {
			t.Errorf("%s: stdout %q", name, out.String())
		}
		if !strings.Contains(errs.String(), c.want) || strings.Count(errs.String(), "\n") != 1 {
			t.Errorf("%s: stderr %q, want one line saying %q", name, errs.String(), c.want)
		}
	}
}
