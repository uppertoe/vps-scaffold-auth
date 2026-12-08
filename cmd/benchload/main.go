// Command benchload drives scripts/bench-container.sh. It is not part of the
// gateway's image: the script builds it for Linux and runs it in a container
// that shares the gateway container's network and process namespaces, so it
// reaches /verify on 127.0.0.1:8080 and reads the gateway's memory from
// /proc/1/status, while its own memory is counted against its own container.
//
//	benchload wait   -url URL -since RFC3339  first 200 from URL, in ms since the time given
//	benchload seed   -db PATH -data-key HEX   seed sessions, roles and a card; print them as shell variables
//	benchload verify -c N -d DUR ...          /verify for a person, a role guard and a network reader
//	benchload cards  -c N -d DUR ...          an administrator's card PDF or QR PNG, concurrently
//	benchload rss                             the gateway's VmRSS and VmHWM, in MiB
//
// It also drives scripts/bench-e2e.sh, through Caddy and over TLS from a
// machine of its own (e2e.go): seedmany, codes and e2e.
//
// Every subcommand prints "key=value" lines, so the script can read them.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/secretbox"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: benchload wait|seed|verify|cards|rss|seedmany|codes|e2e [flags]")
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "wait":
		wait(args)
	case "seed":
		seed(args)
	case "verify":
		verify(args)
	case "cards":
		cards(args)
	case "seedmany":
		seedMany(args)
	case "codes":
		codes(args)
	case "e2e":
		e2eLoad(args)
	case "rss":
		rss, hwm := gatewayMemory()
		fmt.Printf("rss_mib=%.1f\nhwm_mib=%.1f\n", rss, hwm)
	default:
		fail("unknown subcommand " + cmd)
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "benchload:", msg)
	os.Exit(1)
}

// wait polls url until it answers 200 and prints how long after since that
// was. The gateway's start time comes from docker inspect, on the same clock.
func wait(args []string) {
	fs := flag.NewFlagSet("wait", flag.ExitOnError)
	target := fs.String("url", "http://127.0.0.1:8080/healthz", "")
	since := fs.String("since", "", "RFC 3339 time the container started")
	timeout := fs.Duration("timeout", time.Minute, "")
	fs.Parse(args)
	t0, err := time.Parse(time.RFC3339Nano, *since)
	if err != nil {
		fail("-since: " + err.Error())
	}
	c := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(*timeout)
	for time.Now().Before(deadline) {
		if res, err := c.Get(*target); err == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				fmt.Printf("ready_ms=%d\n", time.Since(t0).Milliseconds())
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	fail("no 200 from " + *target)
}

// seed writes, with the gateway stopped, what the load needs: a staff domain
// that holds bench's User role, a person who also holds its Editor role, a
// network that holds net's User role, a session for that person and one for
// an administrator who has passed the second step, and a card. It prints
// the two session tokens and the card's ID.
func seed(args []string) {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	dbPath := fs.String("db", "/data/auth.db", "")
	dataKey := fs.String("data-key", "", "DATA_ENCRYPTION_KEY, in hex")
	person := fs.String("person", "amy@example.org", "")
	admin := fs.String("admin", "admin@example.org", "")
	fs.Parse(args)
	key, err := hex.DecodeString(*dataKey)
	if err != nil {
		fail("-data-key: " + err.Error())
	}
	box, err := secretbox.New(key)
	if err != nil {
		fail("secretbox: " + err.Error())
	}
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
	must("domain", st.AddGroupDomain(ctx, "staff", "example.org"))
	must("roles", st.ApplyRoleChanges(ctx, []store.RoleAssignment{
		{App: "bench", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"},
		{App: "bench", Role: "editor", Kind: store.AssignPerson, Ref: *person, How: store.AssignedByAdmin},
		{App: "net", Role: "user", Kind: store.AssignNetwork, Ref: "bench"},
	}, nil, nil))

	now := time.Now()
	newSession := func(email, role string, step bool) string {
		token, err := session.NewToken()
		must("token", err)
		x := store.Session{
			Hash: session.TokenHash(token), Email: email, Groups: authz.BuildGroups(role, nil),
			SignedIn: now, Renewed: now, TTL: 24 * time.Hour, Expires: now.Add(24 * time.Hour), LastSeen: now,
			Device: "benchload",
		}
		if step {
			x.TOTP, x.Step = true, now.Unix()
		}
		_, err = st.CreateSession(ctx, x)
		must("session", err)
		return token
	}
	personToken := newSession(*person, authz.RoleUser, false)
	adminToken := newSession(*admin, authz.RoleAdmin, true)

	designs, err := st.ListCardDesigns(ctx)
	must("designs", err)
	if len(designs) == 0 {
		fail("no card design")
	}
	token, err := breakglass.GenerateToken()
	must("card token", err)
	enc, err := box.Seal(token)
	must("seal", err)
	card, err := st.CreateBreakGlassCode(ctx, store.BreakGlassCode{
		Label: "Theatre 4 anaesthetic bay", App: "bench", Role: "user", TokenEnc: enc, TokenHash: otp.Hash(token),
		Redirect: "https://app.bench.test/", DesignID: designs[0].ID,
	})
	must("card", err)
	fmt.Printf("PERSON_TOKEN=%s\nADMIN_TOKEN=%s\nCARD_ID=%d\n", personToken, adminToken, card)
}

// kind is one sort of /verify request.
type kind struct {
	name   string
	header map[string]string
}

func verify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	target := fs.String("url", "http://127.0.0.1:8080/verify", "")
	conc := fs.Int("c", 200, "concurrent requests")
	dur := fs.Duration("d", 30*time.Second, "")
	token := fs.String("person", "", "the person's session token")
	domain := fs.String("domain", "bench.test", "")
	fs.Parse(args)
	cookie := session.SessionCookie + "=" + *token
	common := func(host string) map[string]string {
		return map[string]string{
			"X-Forwarded-Host": host + "." + *domain, "X-Forwarded-Uri": "/", "X-Forwarded-Method": "GET",
			"X-Forwarded-Proto": "https", "X-Forwarded-For": "192.0.2.10",
		}
	}
	person := common("app")
	person["X-Auth-App"], person["Cookie"] = "bench", cookie
	role := common("app")
	role["X-Auth-App"], role["X-Auth-Role"], role["Cookie"] = "bench", "editor", cookie
	network := common("net")
	network["X-Auth-App"], network["X-Forwarded-For"] = "net", "10.9.9.9"
	kinds := []kind{{"person", person}, {"role", role}, {"network", network}}

	// Each kind must be admitted before the load starts, or the numbers
	// would measure refusals.
	c := client(*conc)
	for _, k := range kinds {
		if code, _ := get(c, *target, k.header); code != http.StatusOK {
			fail(fmt.Sprintf("%s: /verify answered %d before the load", k.name, code))
		}
	}
	lat := make([][]time.Duration, len(kinds))
	var mu sync.Mutex
	var bad atomic.Int64
	stop := time.Now().Add(*dur)
	peak := samplePeak()
	var wg sync.WaitGroup
	for w := range *conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mine := make([][]time.Duration, len(kinds))
			for i := w; time.Now().Before(stop); i++ {
				k := i % len(kinds)
				t := time.Now()
				code, _ := get(c, *target, kinds[k].header)
				d := time.Since(t)
				if code != http.StatusOK {
					bad.Add(1)
					continue
				}
				mine[k] = append(mine[k], d)
			}
			mu.Lock()
			for k := range kinds {
				lat[k] = append(lat[k], mine[k]...)
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	maxRSS := peak()
	var all []time.Duration
	for k, kd := range kinds {
		report(kd.name, lat[k], *dur)
		all = append(all, lat[k]...)
	}
	report("all", all, *dur)
	_, hwm := gatewayMemory()
	fmt.Printf("errors=%d\npeak_rss_mib=%.1f\nhwm_mib=%.1f\n", bad.Load(), maxRSS, hwm)
}

func cards(args []string) {
	fs := flag.NewFlagSet("cards", flag.ExitOnError)
	base := fs.String("url", "http://127.0.0.1:8080", "")
	conc := fs.Int("c", 8, "concurrent requests")
	dur := fs.Duration("d", 15*time.Second, "")
	token := fs.String("admin", "", "the administrator's session token")
	card := fs.Int64("card", 0, "")
	file := fs.String("file", "pdf", "pdf or qr.png")
	host := fs.String("host", "auth.bench.test", "")
	fs.Parse(args)
	target := *base + "/admin/break/" + strconv.FormatInt(*card, 10) + "/" + *file
	h := map[string]string{"Cookie": session.SessionCookie + "=" + *token, "Host": *host, "X-Forwarded-Proto": "https"}
	c := client(*conc)
	if code, n := get(c, target, h); code != http.StatusOK || n < 1000 {
		fail(fmt.Sprintf("%s answered %d with %d bytes before the load", target, code, n))
	}
	var lat []time.Duration
	var mu sync.Mutex
	var bad atomic.Int64
	stop := time.Now().Add(*dur)
	peak := samplePeak()
	var wg sync.WaitGroup
	for range *conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var mine []time.Duration
			for time.Now().Before(stop) {
				t := time.Now()
				code, _ := get(c, target, h)
				if code != http.StatusOK {
					bad.Add(1)
					continue
				}
				mine = append(mine, time.Since(t))
			}
			mu.Lock()
			lat = append(lat, mine...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	maxRSS := peak()
	report(*file, lat, *dur)
	_, hwm := gatewayMemory()
	fmt.Printf("errors=%d\npeak_rss_mib=%.1f\nhwm_mib=%.1f\n", bad.Load(), maxRSS, hwm)
}

func client(conc int) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns: conc * 2, MaxIdleConnsPerHost: conc * 2, MaxConnsPerHost: 0,
			DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// get sends one request and returns its status and the body's length.
func get(c *http.Client, target string, h map[string]string) (int, int64) {
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		fail(err.Error())
	}
	for k, v := range h {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		return 0, 0
	}
	n, _ := io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode, n
}

// report prints the count, the rate and the percentiles of one set of
// latencies, in milliseconds.
func report(name string, lat []time.Duration, dur time.Duration) {
	slices.Sort(lat)
	pct := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		return float64(lat[min(len(lat)-1, int(p*float64(len(lat))))].Microseconds()) / 1000
	}
	fmt.Printf("%s_count=%d\n%s_rps=%.0f\n%s_p50_ms=%.2f\n%s_p99_ms=%.2f\n%s_max_ms=%.2f\n",
		name, len(lat), name, float64(len(lat))/dur.Seconds(), name, pct(0.50), name, pct(0.99), name, pct(1))
}

// samplePeak reads the gateway's VmRSS every 50 ms until the returned
// function is called, which returns the largest reading in MiB.
func samplePeak() func() float64 {
	done := make(chan struct{})
	var peak float64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			if r, _ := gatewayMemory(); r > peak {
				peak = r
			}
			select {
			case <-done:
				return
			case <-t.C:
			}
		}
	}()
	return func() float64 {
		close(done)
		wg.Wait()
		return peak
	}
}

// gatewayMemory reads VmRSS and VmHWM (the process's peak RSS) of PID 1 in
// the shared process namespace, which is the gateway, in MiB.
func gatewayMemory() (rss, hwm float64) {
	f, err := os.Open("/proc/1/status")
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields := strings.Fields(v)
		if len(fields) == 0 {
			continue
		}
		kb, _ := strconv.ParseFloat(fields[0], 64)
		switch k {
		case "VmRSS":
			rss = kb / 1024
		case "VmHWM":
			hwm = kb / 1024
		}
	}
	return rss, hwm
}
