package main

// The end-to-end benchmark (scripts/bench-e2e.sh): load sent from a machine of
// its own, over TLS, through Caddy and the production guard snippets, to the
// gateway and an app on the server under test. docs/benchmarks.md, "End to
// end through Caddy", records a run.
//
//	benchload seedmany -db PATH -n N -apps K   seed N people's sessions; print their tokens
//	benchload codes -listen ADDR               read the gateway's log on stdin; serve the codes it mailed
//	benchload e2e -addr IP:443 ...             guarded requests, or the realistic mix, at a rate or flat out

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"html"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// seedMany writes, with the gateway stopped, a staff domain that holds the
// User role of each of the apps bench1 to benchK, and a session for each of
// N people at that domain. Each session was renewed at a random moment in
// the half hour before and last seen in the five minutes before, so that the
// renewals (every 30 minutes by default) and the last-seen writes (every 5
// minutes) fall due at a steady rate, as on a server in use, rather than all
// at once. It prints one token a line.
func seedMany(args []string) {
	fs := flag.NewFlagSet("seedmany", flag.ExitOnError)
	dbPath := fs.String("db", "/data/auth.db", "")
	n := fs.Int("n", 10000, "sessions")
	apps := fs.Int("apps", 5, "apps, bench1 to benchK")
	domain := fs.String("email-domain", "example.org", "")
	fs.Parse(args)
	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		fail("store: " + err.Error())
	}
	defer st.Close()
	ctx := context.Background()
	must := func(what string, err error) {
		if err != nil {
			fail(what + ": " + err.Error())
		}
	}
	must("domain group", st.CreateGroupOfKind(ctx, "staff", "Staff", store.GroupKindDomain))
	must("domain", st.AddGroupDomain(ctx, "staff", *domain))
	var roles []store.RoleAssignment
	for k := 1; k <= *apps; k++ {
		roles = append(roles, store.RoleAssignment{App: fmt.Sprintf("bench%d", k), Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"})
	}
	must("roles", st.ApplyRoleChanges(ctx, roles, nil, nil))
	// The groups the gateway itself works out for an address at the domain,
	// so that no session is refused for stale groups and renewed early.
	dbGroups, err := st.GroupsForEmail(ctx, "person0@"+*domain)
	must("groups", err)
	groups := authz.BuildGroups(authz.RoleUser, dbGroups)

	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	now := time.Now()
	for i := range *n {
		token, err := session.NewToken()
		must("token", err)
		renewed := now.Add(-time.Duration(rand.Int64N(int64(30 * time.Minute))))
		seen := now.Add(-time.Duration(rand.Int64N(int64(5 * time.Minute))))
		_, err = st.CreateSession(ctx, store.Session{
			Hash: session.TokenHash(token), Email: fmt.Sprintf("person%d@%s", i, *domain), Groups: groups,
			SignedIn: renewed, Renewed: renewed, TTL: 24 * time.Hour, Expires: renewed.Add(24 * time.Hour), LastSeen: seen,
			Device: "Firefox on Linux",
		})
		must("session", err)
		fmt.Fprintln(w, token)
	}
}

// codes reads the gateway's JSON log on stdin (docker logs -f) and serves the
// sign-in codes the log mail backend wrote, at GET /code?to=ADDRESS, waiting
// up to five seconds for one that has not arrived yet. Each code is served
// once.
func codes(args []string) {
	fs := flag.NewFlagSet("codes", flag.ExitOnError)
	listen := fs.String("listen", ":9099", "")
	fs.Parse(args)
	re := regexp.MustCompile(`"to":"([^"]+)","subject":"(\d+) is your sign-in code"`)
	var mu sync.Mutex
	got := map[string]string{}
	cond := sync.NewCond(&mu)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				mu.Lock()
				got[m[1]] = m[2]
				mu.Unlock()
				cond.Broadcast()
			}
		}
	}()
	// Wakes the waiters now and then, so that a wait can time out.
	go func() {
		for range time.Tick(100 * time.Millisecond) {
			cond.Broadcast()
		}
	}()
	http.HandleFunc("GET /code", func(w http.ResponseWriter, r *http.Request) {
		to := r.URL.Query().Get("to")
		deadline := time.Now().Add(5 * time.Second)
		mu.Lock()
		defer mu.Unlock()
		for got[to] == "" && time.Now().Before(deadline) {
			cond.Wait()
		}
		code := got[to]
		delete(got, to)
		if code == "" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, code)
	})
	fail(http.ListenAndServe(*listen, nil).Error())
}

// The kinds of request the e2e load sends.
const (
	kGuarded = iota // a guarded app's page, with a valid session
	kLogin          // the sign-in page, signed out
	kOwnPage        // the gateway's own page of your sessions, signed in
	kRequest        // a code request (POST /request)
	kVerify         // the code entered (POST /verify-code), which signs in
	nKinds
)

var kindNames = [nKinds]string{"guarded", "login", "ownpage", "request", "verify"}

// e2eLoad sends the load. With -rate it is an open loop: a request is due
// every 1/rate seconds whether or not the earlier ones have been answered,
// and each latency is counted from when the request was due, so a server
// that falls behind is charged for the queue (no coordinated omission).
// Without -rate, -c workers each send the next request as soon as the last
// is answered, which finds the most the server can answer.
func e2eLoad(args []string) {
	fs := flag.NewFlagSet("e2e", flag.ExitOnError)
	addr := fs.String("addr", "", "the server under test, IP:443; every host name is dialled here")
	domain := fs.String("domain", "bench.test", "")
	tokensFile := fs.String("tokens", "tokens.txt", "one session token a line")
	nSessions := fs.Int("sessions", 10000, "how many of the tokens to use")
	apps := fs.Int("apps", 5, "apps, app1 to appK")
	rate := fs.Float64("rate", 0, "requests a second; 0 sends flat out with -c workers")
	conc := fs.Int("c", 64, "workers without -rate; the most requests in flight with it")
	conns := fs.Int("conns", 64, "the most connections to each host, as a few dozen browsers in use at once would hold")
	dur := fs.Duration("d", 30*time.Second, "")
	warm := fs.Duration("warm", 5*time.Second, "load sent first and not counted")
	newConn := fs.Float64("new-conn", 0.02, "the share of requests that close their connection after, so the next opens a new one")
	mix := fs.String("mix", "guarded", "guarded, or real: 98% guarded, 1.5% the gateway's own pages, 0.5% sign-in by code")
	codesURL := fs.String("codes", "", "the codes server (benchload codes), for -mix real")
	label := fs.String("label", "", "a prefix for every key printed")
	prime := fs.Bool("prime", false, "first send one guarded request for each session, not counted")
	caFile := fs.String("ca", "", "the PEM certificate of the CA that issued the server's certificates (Caddy's internal CA); required")
	fs.Parse(args)

	tokens := readTokens(*tokensFile, *nSessions)
	if *caFile == "" {
		fail("e2e: -ca is required: the server's certificates are checked against it")
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		fail("e2e: " + err.Error())
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		fail("e2e: " + *caFile + " holds no PEM certificate")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, *addr)
		},
		// The server's certificates come from Caddy's internal CA, whose
		// root is given with -ca and checked like any other.
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, ClientSessionCache: tls.NewLRUClientSessionCache(4096)},
		MaxIdleConns:    8 * *conns, MaxIdleConnsPerHost: *conns, MaxConnsPerHost: *conns,
		IdleConnTimeout: 90 * time.Second, DisableCompression: true,
	}
	c := &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var stats [nKinds]*lat
	for i := range stats {
		stats[i] = &lat{}
	}
	var counting atomic.Bool
	var cookies, refused atomic.Int64
	record := func(k int, due time.Time, ok bool) {
		if !counting.Load() {
			return
		}
		if !ok {
			stats[k].bad.Add(1)
			return
		}
		stats[k].add(time.Since(due))
	}
	l := &loader{c: c, domain: *domain, tokens: tokens, apps: *apps, newConn: *newConn, codes: *codesURL, mix: *mix,
		record: record, cookies: &cookies}

	// Every guarded app and both gateway pages must answer as expected
	// before the load starts, or the numbers would measure refusals.
	for k := 1; k <= *apps; k++ {
		if code := l.guarded(tokens[0], k); code != http.StatusOK {
			fail(fmt.Sprintf("app%d answered %d before the load", k, code))
		}
	}
	if *mix == "real" {
		if !l.signIn(0) {
			fail("a sign-in by code failed before the load")
		}
	}

	if *prime {
		// The first request for a session last seen more than five minutes
		// ago writes its last-seen time, so a set of sessions used for the
		// first time would otherwise put a burst of writes into the first
		// step that no server in use sees.
		next := make(chan string)
		var wg sync.WaitGroup
		for range min(*conc, 64) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for tok := range next {
					l.guarded(tok, 1+rand.IntN(l.apps))
				}
			}()
		}
		for _, tok := range tokens {
			next <- tok
		}
		close(next)
		wg.Wait()
	}

	ruStart := rusage()
	var start, stop time.Time
	if *rate > 0 {
		sem := make(chan struct{}, *conc)
		interval := time.Duration(float64(time.Second) / *rate)
		t0 := time.Now()
		end := t0.Add(*warm + *dur)
		var wg sync.WaitGroup
		for i := 0; ; i++ {
			due := t0.Add(time.Duration(i) * interval)
			if due.After(end) {
				break
			}
			if d := time.Until(due); d > 0 {
				time.Sleep(d)
			}
			if !counting.Load() && time.Since(t0) >= *warm {
				counting.Store(true)
				start = time.Now()
			}
			select {
			case sem <- struct{}{}:
			default:
				// More than -c requests are waiting: the server has fallen
				// behind, and the request is counted as refused.
				if counting.Load() {
					refused.Add(1)
				}
				continue
			}
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				l.one(due)
			}()
		}
		stop = time.Now()
		wg.Wait()
	} else {
		t0 := time.Now()
		end := t0.Add(*warm + *dur)
		go func() {
			time.Sleep(*warm)
			start = time.Now()
			counting.Store(true)
		}()
		var wg sync.WaitGroup
		for range *conc {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(end) {
					l.one(time.Now())
				}
			}()
		}
		wg.Wait()
		stop = time.Now()
	}
	ruEnd := rusage()
	secs := stop.Sub(start).Seconds()

	p := func(k, v string, a ...any) { fmt.Printf("%s%s="+v+"\n", append([]any{*label, k}, a...)...) }
	var all []time.Duration
	var bad int64
	for k, s := range stats {
		if len(s.d) == 0 && s.bad.Load() == 0 {
			continue
		}
		s.report(*label+kindNames[k], secs)
		all = append(all, s.d...)
		bad += s.bad.Load()
	}
	(&lat{d: all}).report(*label+"all", secs)
	p("errors", "%d", bad)
	p("refused", "%d", refused.Load())
	p("set_cookie", "%d", cookies.Load())
	p("start_unix", "%.3f", float64(start.UnixMilli())/1000)
	p("stop_unix", "%.3f", float64(stop.UnixMilli())/1000)
	p("loadgen_cpu_s", "%.2f", ruEnd-ruStart)
	p("loadgen_cpu_pct", "%.0f", 100*(ruEnd-ruStart)/stop.Sub(start).Seconds())
}

type lat struct {
	mu  sync.Mutex
	d   []time.Duration
	bad atomic.Int64
}

func (l *lat) add(d time.Duration) { l.mu.Lock(); l.d = append(l.d, d); l.mu.Unlock() }

func (l *lat) report(name string, secs float64) {
	slices.Sort(l.d)
	pct := func(p float64) float64 {
		if len(l.d) == 0 {
			return 0
		}
		return float64(l.d[min(len(l.d)-1, int(p*float64(len(l.d))))].Microseconds()) / 1000
	}
	fmt.Printf("%s_count=%d\n%s_rps=%.0f\n%s_p50_ms=%.2f\n%s_p95_ms=%.2f\n%s_p99_ms=%.2f\n%s_max_ms=%.2f\n%s_errors=%d\n",
		name, len(l.d), name, float64(len(l.d))/secs, name, pct(0.50), name, pct(0.95), name, pct(0.99), name, pct(1), name, l.bad.Load())
}

type loader struct {
	c       *http.Client
	domain  string
	tokens  []string
	apps    int
	newConn float64
	codes   string
	mix     string
	record  func(kind int, due time.Time, ok bool)
	cookies *atomic.Int64
	flows   atomic.Int64
}

// one sends the request due at due: under -mix real, 98% guarded requests,
// 1.5% the gateway's own pages (half the sign-in page, half the page of
// your sessions), and 0.25% the start of a sign-in, which is two requests
// (the code request and the code), so 0.5% of requests.
func (l *loader) one(due time.Time) {
	tok := l.tokens[rand.IntN(len(l.tokens))]
	if l.mix == "real" {
		switch r := rand.Float64(); {
		case r < 0.0075:
			code := l.page("/login", "")
			l.record(kLogin, due, code == http.StatusOK)
			return
		case r < 0.015:
			code := l.page("/sessions", tok)
			l.record(kOwnPage, due, code == http.StatusOK)
			return
		case r < 0.0175:
			l.signIn(int(l.flows.Add(1)))
			return
		}
	}
	code := l.guarded(tok, 1+rand.IntN(l.apps))
	l.record(kGuarded, due, code == http.StatusOK)
}

func (l *loader) newRequest(method, host, path string, body io.Reader) *http.Request {
	req, err := http.NewRequest(method, "https://"+host+"."+l.domain+path, body)
	if err != nil {
		fail(err.Error())
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Close = rand.Float64() < l.newConn
	return req
}

func (l *loader) send(req *http.Request) (int, http.Header, string) {
	res, err := l.c.Do(req)
	if err != nil {
		return 0, nil, ""
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if len(res.Header.Values("Set-Cookie")) > 0 {
		l.cookies.Add(1)
	}
	return res.StatusCode, res.Header, string(b)
}

func (l *loader) guarded(tok string, app int) int {
	req := l.newRequest(http.MethodGet, fmt.Sprintf("app%d", app), "/", nil)
	req.Header.Set("Cookie", session.SessionCookie+"="+tok)
	code, _, _ := l.send(req)
	return code
}

func (l *loader) page(path, tok string) int {
	req := l.newRequest(http.MethodGet, "auth", path, nil)
	if tok != "" {
		req.Header.Set("Cookie", session.SessionCookie+"="+tok)
	}
	code, _, _ := l.send(req)
	return code
}

var reHiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// signIn is a person signing in by code from the sign-in page they already
// have: the code request, then the code, read from the gateway's log by the
// codes server. Each flow is a new address at the staff domain, so no
// address's limits are reached. Each step is timed from when it was sent.
func (l *loader) signIn(n int) bool {
	email := fmt.Sprintf("signin%d-%d@example.org", n, rand.IntN(1<<30))
	form := url.Values{"email": {email}, "rd": {"https://app1." + l.domain + "/"}}
	post := func(path string, form url.Values, cookies []*http.Cookie) (int, http.Header, string, time.Time) {
		req := l.newRequest(http.MethodPost, "auth", path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://auth."+l.domain)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		t := time.Now()
		code, h, body := l.send(req)
		return code, h, body, t
	}
	code, h, body, t := post("/request", form, nil)
	l.record(kRequest, t, code == http.StatusOK)
	if code != http.StatusOK {
		return false
	}
	var cookies []*http.Cookie
	for _, line := range h.Values("Set-Cookie") {
		if c, err := http.ParseSetCookie(line); err == nil {
			cookies = append(cookies, &http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	res, err := http.Get(l.codes + "/code?to=" + url.QueryEscape(email))
	if err != nil {
		l.record(kVerify, time.Now(), false)
		return false
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		l.record(kVerify, time.Now(), false)
		return false
	}
	next := url.Values{}
	for _, m := range reHiddenField.FindAllStringSubmatch(body, -1) {
		next.Set(m[1], html.UnescapeString(m[2]))
	}
	next.Set("code", string(b))
	code, h, _, t = post("/verify-code", next, cookies)
	ok := code == http.StatusFound && strings.Contains(strings.Join(h.Values("Set-Cookie"), "\n"), session.SessionCookie+"=")
	l.record(kVerify, t, ok)
	return ok
}

func readTokens(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		fail(err.Error())
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() && len(out) < n {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			out = append(out, t)
		}
	}
	if len(out) < n {
		fail(fmt.Sprintf("%s holds %d tokens, not %d", path, len(out), n))
	}
	return out
}

// rusage is this process's user and system CPU time so far, in seconds.
func rusage() float64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()).Seconds()
}
