//go:build timing

// The timing probe: regression-mining register CRM-004
// (vps-base-template docs/assurance/regression-mining/CRM-004.yaml). The
// upstream fault, Django CVE-2024-39329, let authentication take measurably
// less time for some usernames than for others, which showed which existed.
// G11 sends mail after the response, so the mail relay cannot be timed; this
// probe checks that nothing else in /request or /verify-code takes longer
// for an address that may sign in than for a decoy.
//
// It is not part of the unit suite or CI: timing needs a quiet machine and a
// few minutes. Run it with
//
//	go test -tags timing -run TestTimingProbe -count=1 -timeout 30m ./internal/server
//
// TIMING_N sets the samples per address and step (default 400), and
// TIMING_OUT names a file the results are appended to. The test fails when,
// for any step and mail relay, a two-sample Kolmogorov-Smirnov test gives
// p < 0.001 and the medians differ by more than the floor: 10 microseconds
// by default, which is right for this in-process probe, or TIMING_FLOOR_US.
// (A 2 ms floor, first agreed for a probe across a network, hid a real
// 25 to 90 microsecond difference that this probe's statistics found.) TestTimingProbeDetects
// runs the same probe against a deliberately broken variant that waits 20 ms
// for an address that may sign in, and passes only if the probe notices.

package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
)

const (
	timingKnown  = "user@example.com"
	timingDecoy  = "user@exbmple.com"
	timingAlpha  = 0.001
	timingRelays = "fast,slow,failing"
)

// timingSender is the controlled mail relay: fast passes each message on at
// once, slow holds each for two seconds, failing refuses each.
type timingSender struct {
	*captureSender
	mode string
}

func (s *timingSender) Send(ctx context.Context, m email.Message) error {
	switch s.mode {
	case "failing":
		return errors.New("relay refused")
	case "slow":
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.captureSender.Send(ctx, m)
}

// timingServer is a gateway on a real listener whose limits a probe of
// hundreds of requests does not reach. slowKnown, when set, is the broken
// variant: every request naming the address that may sign in waits for it.
func timingServer(t *testing.T, relay string, slowKnown time.Duration) *httptest.Server {
	t.Helper()
	srv, capture := testServerWith(t, func(c *config.Config) {
		c.OTPMaxAttempts = 1 << 20
		c.OTPMaxTotalAttempts = 1 << 20
		c.OTPMaxDailyWrong = 1 << 20
		c.OTPMaxDailyWrongSite = 1 << 20
		c.OTPResendCooldown = time.Nanosecond
		c.RateLimitPerEmail = config.RateLimit{Count: 1 << 20, Window: time.Minute}
		c.RateLimitPerEmailCeiling = config.RateLimit{Count: 1 << 20, Window: time.Hour}
		c.RateLimitPerIP = config.RateLimit{Count: 1 << 20, Window: time.Minute}
	})
	srv.sender = &timingSender{captureSender: capture, mode: relay}
	h := srv.Handler()
	if slowKnown > 0 {
		inner := h
		h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_ = r.ParseForm()
				if r.PostFormValue("email") == timingKnown || strings.Contains(r.Header.Get("Cookie"), "probe-known") {
					time.Sleep(slowKnown)
				}
			}
			inner.ServeHTTP(w, r)
		})
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

// timingSample times one step for addr through a real HTTP connection. A
// wrong code is timed after its own /request, from a fresh browser.
func timingSample(t *testing.T, ts *httptest.Server, step, addr string, marked bool) time.Duration {
	t.Helper()
	jar := map[string]string{}
	post := func(path string, form url.Values) time.Duration {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", "203.0.113.30")
		var ck []string
		for k, v := range jar {
			ck = append(ck, k+"="+v)
		}
		if marked && addr == timingKnown {
			ck = append(ck, "probe-known=1") // the broken variant's marker
		}
		if len(ck) > 0 {
			req.Header.Set("Cookie", strings.Join(ck, "; "))
		}
		start := time.Now()
		res, err := ts.Client().Do(req)
		d := time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range res.Cookies() {
			jar[c.Name] = c.Value
		}
		res.Body.Close()
		return d
	}
	d := post("/request", url.Values{"email": {addr}})
	if step == "verify-code" {
		d = post("/verify-code", url.Values{"code": {"000000"}})
	}
	return d
}

// ks is the two-sample Kolmogorov-Smirnov statistic and its asymptotic
// p-value.
func ks(a, b []float64) (d, p float64) {
	sort.Float64s(a)
	sort.Float64s(b)
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		x := math.Min(a[i], b[j])
		for i < len(a) && a[i] <= x {
			i++
		}
		for j < len(b) && b[j] <= x {
			j++
		}
		d = math.Max(d, math.Abs(float64(i)/float64(len(a))-float64(j)/float64(len(b))))
	}
	n := float64(len(a)) * float64(len(b)) / float64(len(a)+len(b))
	lambda := (math.Sqrt(n) + 0.12 + 0.11/math.Sqrt(n)) * d
	if lambda < 0.3 {
		// The series converges too slowly here; the p-value is within
		// 1e-6 of 1.
		return d, 1
	}
	for k := 1; k <= 100; k++ {
		p += 2 * math.Pow(-1, float64(k-1)) * math.Exp(-2*float64(k*k)*lambda*lambda)
	}
	return d, math.Min(math.Max(p, 0), 1)
}

func median(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// timingFloor is the smallest difference of medians the probe acts on.
func timingFloor() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("TIMING_FLOOR_US")); err == nil && v >= 0 {
		return time.Duration(v) * time.Microsecond
	}
	return 10 * time.Microsecond
}

type timingResult struct {
	relay, step        string
	n                  int
	d, p               float64
	medKnown, medDecoy float64 // milliseconds
	distinguishable    bool
}

func (r timingResult) String() string {
	return fmt.Sprintf("relay=%s step=%s n=%d ks_d=%.4f p=%.3g median_known_ms=%.3f median_decoy_ms=%.3f distinguishable=%v",
		r.relay, r.step, r.n, r.d, r.p, r.medKnown, r.medDecoy, r.distinguishable)
}

// probe samples both addresses, interleaved so that drift in the machine's
// load falls on both alike, for each relay and step.
func probe(t *testing.T, slowKnown time.Duration) []timingResult {
	n := 400
	if v, err := strconv.Atoi(os.Getenv("TIMING_N")); err == nil && v > 0 {
		n = v
	}
	var out []timingResult
	for _, relay := range strings.Split(timingRelays, ",") {
		ts := timingServer(t, relay, slowKnown)
		for _, step := range []string{"request", "verify-code"} {
			// Warm the server's caches and connections first.
			for i := 0; i < 20; i++ {
				timingSample(t, ts, step, timingKnown, slowKnown > 0)
				timingSample(t, ts, step, timingDecoy, slowKnown > 0)
			}
			var known, decoy []float64
			for i := 0; i < n; i++ {
				first, second := timingKnown, timingDecoy
				if i%2 == 1 {
					first, second = second, first
				}
				for _, a := range []string{first, second} {
					ms := float64(timingSample(t, ts, step, a, slowKnown > 0)) / float64(time.Millisecond)
					if a == timingKnown {
						known = append(known, ms)
					} else {
						decoy = append(decoy, ms)
					}
				}
			}
			mk, md := median(known), median(decoy)
			d, p := ks(append([]float64(nil), known...), append([]float64(nil), decoy...))
			r := timingResult{relay: relay, step: step, n: n, d: d, p: p, medKnown: mk, medDecoy: md,
				distinguishable: p < timingAlpha && math.Abs(mk-md) > float64(timingFloor())/float64(time.Millisecond)}
			t.Log(r)
			out = append(out, r)
		}
	}
	if f := os.Getenv("TIMING_OUT"); f != "" {
		w, err := os.OpenFile(f, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err == nil {
			for _, r := range out {
				fmt.Fprintf(w, "%s %s variant=%s %s\n", time.Now().UTC().Format(time.RFC3339), t.Name(), variantName(slowKnown), r)
			}
			w.Close()
		}
	}
	return out
}

func variantName(slow time.Duration) string {
	if slow == 0 {
		return "real"
	}
	return "slow-known-" + slow.String()
}

// For every relay and step, the time taken does not tell an address that
// may sign in from a decoy.
func TestTimingProbe(t *testing.T) {
	for _, r := range probe(t, 0) {
		if r.distinguishable {
			t.Errorf("timing tells the addresses apart: %s", r)
		}
	}
}

// The probe notices a variant that waits 20 ms for an address that may sign
// in, at every relay and step.
func TestTimingProbeDetects(t *testing.T) {
	for _, r := range probe(t, 20*time.Millisecond) {
		if !r.distinguishable {
			t.Errorf("the probe did not notice the broken variant: %s", r)
		}
	}
}

// ks agrees with known values: identical samples give d=0 and p=1; disjoint
// samples give d=1 and a tiny p.
func TestTimingKS(t *testing.T) {
	a := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if d, p := ks(append([]float64(nil), a...), append([]float64(nil), a...)); d != 0 || p < 0.99 {
		t.Errorf("identical: d=%v p=%v", d, p)
	}
	b := []float64{11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	if d, p := ks(a, b); d != 1 || p > 0.001 {
		t.Errorf("disjoint: d=%v p=%v", d, p)
	}
}
