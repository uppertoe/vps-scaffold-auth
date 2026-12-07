// Command stub stands in for the Front desk's two services in the
// demonstration's end-to-end stack: "capture" is an SMTP sink that keeps each
// message by recipient and serves it at GET /last?to=, and "probe" fetches a
// URL and prints the status, for a connectivity check from inside a
// container, and "call" makes one API request. It is test code: it is never part of the gateway's image.
package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: stub capture | stub probe URL")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "capture":
		capture()
	case "call":
		// stub call METHOD URL TOKEN BODY: one request, printing the status
		// on the first line and the body after it.
		var body io.Reader
		if len(os.Args) > 5 && os.Args[5] != "" {
			body = strings.NewReader(os.Args[5])
		}
		req, err := http.NewRequest(os.Args[2], os.Args[3], body)
		if err != nil {
			os.Exit(2)
		}
		if len(os.Args) > 4 && os.Args[4] != "" {
			req.Header.Set("Authorization", "Bearer "+os.Args[4])
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			fmt.Println("unreachable")
			os.Exit(1)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		fmt.Println(res.StatusCode)
		fmt.Print(string(b))
	case "probe":
		c := &http.Client{Timeout: 3 * time.Second}
		res, err := c.Get(os.Args[2])
		if err != nil {
			fmt.Println("unreachable")
			os.Exit(1)
		}
		res.Body.Close()
		fmt.Println(res.StatusCode)
	default:
		os.Exit(2)
	}
}

var (
	mu   sync.Mutex
	last = map[string]string{}
)

func capture() {
	ln, err := net.Listen("tcp", ":2525")
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go session(c)
		}
	}()
	http.HandleFunc("/last", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		io.WriteString(w, last[r.URL.Query().Get("to")])
	})
	panic(http.ListenAndServe(":8025", nil))
}

func session(c net.Conn) {
	defer c.Close()
	rd := bufio.NewReader(c)
	say := func(s string) { fmt.Fprintf(c, "%s\r\n", s) }
	say("220 capture")
	var to []string
	for {
		line, err := rd.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 capture")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			addr := strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<> \r\n")
			to = append(to, strings.ToLower(addr))
			say("250 ok")
		case cmd == "DATA":
			say("354 go on")
			var b strings.Builder
			for {
				l, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			mu.Lock()
			// The test checks that each message names exactly one recipient.
			key := strings.Join(to, ",")
			last[key] = b.String()
			mu.Unlock()
			to = nil
			say("250 kept")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}
