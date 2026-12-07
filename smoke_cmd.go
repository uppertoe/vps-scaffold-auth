package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// runSmokeSession is -smoke-session, for the platform's deploy check. The
// hook runs it inside the gateway's container:
//
//	docker compose exec -T auth /app -smoke-session
//
// It asks the running gateway, over loopback, for a smoke session, and prints
// the answer as one line of JSON: the cookie's name, its value, its expiry
// (RFC 3339, UTC) and AUTH_PUBLIC_URL. The session is refused at every guard
// and lasts two minutes (internal/server/smoke.go). It loads no settings and
// opens no database. It returns 0 when the session was made and 1 otherwise,
// with one line on stderr; an older gateway, which does not know the flag,
// exits 2.
func runSmokeSession(listenAddr string, stdout, stderr io.Writer) int {
	target := localURL(listenAddr, "/smoke-session")
	client := &http.Client{Timeout: 5 * time.Second}
	res, err := client.Post(target, "", nil)
	if err != nil {
		fmt.Fprintf(stderr, "smoke-session: The gateway did not answer at %s: %v\n", target, err)
		return 1
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusInternalServerError:
		fmt.Fprintln(stderr, "smoke-session: The gateway could not save the smoke session.")
		return 1
	case res.StatusCode != http.StatusOK:
		fmt.Fprintf(stderr, "smoke-session: The gateway refused to start a smoke session (status %d).\n", res.StatusCode)
		return 1
	}
	var a struct {
		Cookie    string `json:"cookie"`
		Value     string `json:"value"`
		Expires   string `json:"expires"`
		PublicURL string `json:"public_url"`
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err == nil {
		err = json.Unmarshal(body, &a)
	}
	if err == nil {
		_, err = time.Parse(time.RFC3339, a.Expires)
	}
	if err != nil || a.Cookie == "" || a.Value == "" || a.PublicURL == "" {
		fmt.Fprintln(stderr, "smoke-session: The gateway sent an answer this command cannot read.")
		return 1
	}
	out, _ := json.Marshal(a)
	fmt.Fprintf(stdout, "%s\n", out)
	return 0
}

// localURL is the address of path on the gateway in this container, from
// LISTEN_ADDR: a listen address with no host (":8080", the default) is
// dialled on 127.0.0.1.
func localURL(listenAddr, path string) string {
	if listenAddr == "" {
		listenAddr = ":8080"
	}
	if strings.HasPrefix(listenAddr, ":") {
		return "http://127.0.0.1" + listenAddr + path
	}
	return "http://" + listenAddr + path
}
