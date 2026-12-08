package ratelimit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func TestAllowWithinLimit(t *testing.T) {
	l := New(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !l.Allow("k") {
			t.Fatalf("event %d should be allowed", i)
		}
	}
	if l.Allow("k") {
		t.Error("4th event should be denied")
	}
}

func TestKeysAreIndependent(t *testing.T) {
	l := New(1, time.Minute)
	if !l.Allow("a") {
		t.Error("a first should pass")
	}
	if !l.Allow("b") {
		t.Error("b first should pass")
	}
	if l.Allow("a") {
		t.Error("a second should be denied")
	}
}

func TestRefillOverTime(t *testing.T) {
	l := New(2, time.Minute)
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }

	//lint:ignore SA4000 Allow spends a token, so each call is a separate step.
	if !l.Allow("k") || !l.Allow("k") {
		t.Fatal("first two should pass")
	}
	if l.Allow("k") {
		t.Fatal("third should be denied immediately")
	}
	// Advance past one window: tokens fully refill.
	clock = clock.Add(time.Minute)
	if !l.Allow("k") {
		t.Error("should be allowed after refill window")
	}
}

func TestRefundReturnsOneToken(t *testing.T) {
	l := New(2, time.Hour)
	//lint:ignore SA4000 Allow spends a token, so each call is a separate step.
	if !l.Allow("k") || !l.Allow("k") {
		t.Fatal("first two should pass")
	}
	l.Refund("k")
	if !l.Allow("k") {
		t.Fatal("a refunded token should be spendable")
	}
	if l.Allow("k") {
		t.Fatal("only one token was refunded")
	}
	for i := 0; i < 5; i++ {
		l.Refund("k")
	}
	//lint:ignore SA4000 Allow spends a token, so each call is a separate step.
	if !l.Allow("k") || !l.Allow("k") || l.Allow("k") {
		t.Error("refunds should not raise a bucket above its limit")
	}
}

// A spray of distinct keys does not grow the map without bound: buckets that
// have refilled are swept, at most once per gcInterval.
func TestSprayIsSwept(t *testing.T) {
	l := New(5, time.Minute) // a spent token refills in 12 s
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	for i := 0; i < 50_000; i++ {
		l.Allow(fmt.Sprintf("k%d", i))
		clock = clock.Add(10 * time.Millisecond) // 100 new keys a second
	}
	// At 100 keys a second and 12 s to refill, about 1,200 are live; allow for
	// the sweep running only once a second.
	if n := len(l.buckets); n > 2*gcThreshold {
		t.Errorf("map holds %d buckets after a spray, want about 1,300", n)
	}
}

// Sweeping never forgets a bucket that is still limiting.
func TestSweepKeepsSpentBuckets(t *testing.T) {
	l := New(1, time.Hour)
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	l.Allow("held")
	for i := 0; i < 3*gcThreshold; i++ {
		clock = clock.Add(2 * time.Millisecond)
		l.Allow(fmt.Sprintf("k%d", i))
	}
	if l.Allow("held") {
		t.Error("a spent bucket was swept and its key allowed again")
	}
}

// realisticKey is a key of the size the busiest limiter sees: an address and
// an IPv6 client address.
func realisticKey(i int) string {
	return fmt.Sprintf("firstname.lastname%07d@health.example.org.au|2001:db8:1234:5678:9abc:def0:%04x:%04x", i, i>>16&0xffff, i&0xffff)
}

func heapAlloc() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// The heap a bucket costs, which DefaultMaxKeys is sized from, for a key of
// an IPv6 client address, of an address and that, and of the longest address
// the gateway accepts (254 bytes) and that.
func TestHeapPerBucket(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  func(int) string
		max  float64
	}{
		{"ip", func(i int) string {
			return fmt.Sprintf("2001:db8:1234:5678:9abc:def0:%04x:%04x", i>>16&0xffff, i&0xffff)
		}, 250},
		{"address|ip", realisticKey, 350},
		{"longest address|ip", func(i int) string {
			return strings.Repeat("a", 254-len("@example.org")-7) + fmt.Sprintf("%07d", i) + "@example.org|" + realisticKey(i)[63:]
		}, 550},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const n = 50_000
			keys := make([]string, n)
			for i := range keys {
				keys[i] = tc.key(i)
			}
			before := heapAlloc()
			l := New(5, 15*time.Minute)
			for _, k := range keys {
				l.Allow(k)
			}
			after := heapAlloc()
			runtime.KeepAlive(l)
			// The keys were allocated before the measurement, so it counts
			// the bucket, its map entry and the key's header, not the key's
			// bytes: add those for the size of a bucket in use.
			per := float64(after-before)/n + float64(len(keys[0]))
			t.Logf("about %.0f bytes a bucket with a %d-byte key; %d buckets is about %.0f MB", per, len(keys[0]), DefaultMaxKeys, per*DefaultMaxKeys/1e6)
			if per > tc.max {
				t.Errorf("a bucket costs about %.0f bytes, more than the %.0f DefaultMaxKeys is sized for", per, tc.max)
			}
		})
	}
}

// A spray of new keys at a high rate, against a limit whose buckets take an
// hour to refill, keeps the limiter at its bound, and its heap with it.
func TestSprayIsBoundedByMaxKeys(t *testing.T) {
	const max = 2_000
	l := New(5, time.Hour, WithMaxKeys(max))
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	before := heapAlloc()
	for i := 0; i < 200_000; i++ {
		if !l.Allow(realisticKey(i)) {
			t.Fatalf("key %d refused, though the buckets the spray leaves have tokens", i)
		}
		if n := len(l.buckets); n > max {
			t.Fatalf("limiter holds %d buckets after %d keys, above its bound of %d", n, i+1, max)
		}
		clock = clock.Add(time.Millisecond) // 1,000 new keys a second
	}
	grown := int64(heapAlloc()) - int64(before)
	runtime.KeepAlive(l)
	if grown > max*1024 {
		t.Errorf("heap grew by %d bytes over a spray, want under %d for %d buckets", grown, max*1024, max)
	}
	if got := countList(&l.live) + countList(&l.spent); got != len(l.buckets) {
		t.Errorf("the lists hold %d buckets, the map %d", got, len(l.buckets))
	}
}

func countList(q *list) int {
	n := 0
	for b := q.front; b != nil; b = b.next {
		n++
	}
	return n
}

// The bound forgets buckets that have a token left, never a spent one.
func TestMaxKeysKeepsSpentBuckets(t *testing.T) {
	l := New(2, time.Hour, WithMaxKeys(100))
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	//lint:ignore SA4000 Allow spends a token, so each call is a separate step.
	if !l.Allow("held") || !l.Allow("held") {
		t.Fatal("held's first two should pass")
	}
	for i := 0; i < 10_000; i++ {
		clock = clock.Add(time.Millisecond)
		if !l.Allow(fmt.Sprintf("k%d", i)) { // one of two tokens: not spent
			t.Fatalf("spray key %d refused", i)
		}
	}
	if len(l.buckets) > 100 {
		t.Errorf("limiter holds %d buckets, above its bound of 100", len(l.buckets))
	}
	// The deficit slots would restore a forgotten bucket, so check that it
	// was kept as well as that it still limits.
	if _, ok := l.buckets["held"]; !ok {
		t.Error("a spent bucket was forgotten under the bound")
	}
	if l.Allow("held") {
		t.Error("a spent bucket was forgotten under the bound and its key allowed again")
	}
}

// A key that already has a bucket keeps its exact allowance under a spray at
// the bound.
func TestKnownKeyServedUnderSpray(t *testing.T) {
	const max = 500
	l := New(5, 15*time.Minute, WithMaxKeys(max))
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	spray := 0
	sprayFor := func(n int) {
		for i := 0; i < n; i++ {
			clock = clock.Add(time.Millisecond)
			l.Allow(fmt.Sprintf("spray%d", spray))
			spray++
		}
	}
	sprayFor(2 * max)
	//lint:ignore SA4000 Allow spends a token, so each call is a separate step.
	if !l.Allow("owner") || !l.Allow("owner") {
		t.Fatal("owner's first two should pass")
	}
	// Between the owner's requests the spray adds fewer keys than the bound,
	// and the owner's tokens refill by under one in the time.
	for i := 0; i < 3; i++ {
		sprayFor(max / 2)
		if _, ok := l.buckets["owner"]; !ok {
			t.Fatalf("owner's bucket, in use, was forgotten under spray")
		}
		if !l.Allow("owner") {
			t.Fatalf("owner's request %d refused under spray", i+3)
		}
	}
	sprayFor(max / 2)
	if l.Allow("owner") {
		t.Error("owner allowed a sixth request: the spray reset its bucket")
	}
}

// With every bucket spent and the limiter at its bound, a new key is refused,
// and the refusal is logged at most once a minute with the limiter's name and
// count.
func TestAllSpentRefusesNewKeysAndLogs(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	l := New(1, time.Hour, WithMaxKeys(10), WithName("per_email"))
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	for i := 0; i < 10; i++ {
		if !l.Allow(fmt.Sprintf("k%d", i)) {
			t.Fatalf("k%d's first should pass", i)
		}
	}
	for i := 0; i < 5; i++ {
		clock = clock.Add(time.Second)
		if l.Allow(fmt.Sprintf("new%d", i)) {
			t.Fatalf("new%d allowed with every bucket spent", i)
		}
	}
	l.Refund("new0") // a refused key is not added by a refund
	if len(l.buckets) != 10 {
		t.Fatalf("limiter holds %d buckets, want 10", len(l.buckets))
	}
	if l.Allow("k0") {
		t.Error("a spent key was allowed while the limiter was full")
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("logged %d lines for refusals within a minute, want 1:\n%s", len(lines), logs.String())
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["level"] != "WARN" || rec["msg"] != LogRefused || rec["limiter"] != "per_email" || rec["buckets"] != float64(10) || rec["refused"] != float64(1) {
		t.Errorf("warning = %v", rec)
	}

	// A minute on, the next refusal is logged with those held back.
	clock = clock.Add(time.Minute)
	if l.Allow("later") {
		t.Fatal("later allowed with every bucket spent")
	}
	lines = strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], `"refused":5`) {
		t.Errorf("after a minute, want a second warning counting 5 refusals:\n%s", logs.String())
	}

	// Once a spent bucket regains a token it may be forgotten for a new key.
	clock = clock.Add(time.Hour)
	if !l.Allow("afterwards") {
		t.Error("a new key was refused after the spent buckets refilled")
	}
}

// checkInvariants checks that every bucket is in the map under its key and on
// exactly the list its tokens call for, that each list runs least recently
// seen first with consistent links, and that the map is within its bound.
func checkInvariants(t *testing.T, l *Limiter) {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buckets) > l.maxKeys {
		t.Errorf("limiter holds %d buckets, above its bound of %d", len(l.buckets), l.maxKeys)
	}
	seen := 0
	for _, q := range []struct {
		name  string
		list  *list
		spent bool
	}{{"live", &l.live, false}, {"spent", &l.spent, true}} {
		var prev *bucket
		for b := q.list.front; b != nil; prev, b = b, b.next {
			seen++
			if b.prev != prev {
				t.Fatalf("%s list: %q's back link is wrong", q.name, b.key)
			}
			if l.buckets[b.key] != b {
				t.Errorf("%s list: %q is not the map's bucket for its key", q.name, b.key)
			}
			if b.spent != q.spent || (b.tokens < 1) != q.spent {
				t.Errorf("%s list: %q has %.2f tokens, spent = %v", q.name, b.key, b.tokens, b.spent)
			}
			if prev != nil && b.lastSeen.Before(prev.lastSeen) {
				t.Errorf("%s list: %q was seen before %q, which is ahead of it", q.name, b.key, prev.key)
			}
		}
		if q.list.back != prev {
			t.Errorf("%s list: its back is not its last bucket", q.name)
		}
	}
	if seen != len(l.buckets) {
		t.Errorf("the lists hold %d buckets, the map %d", seen, len(l.buckets))
	}
}

// Each change of a bucket by Allow or Refund leaves it on the list its tokens
// call for.
func TestListsFollowAllowAndRefund(t *testing.T) {
	l := New(2, time.Hour)
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	onSpent := func(want bool) {
		t.Helper()
		checkInvariants(t, l)
		if b := l.buckets["k"]; b == nil || b.spent != want {
			t.Fatalf("k on the spent list = %v, want %v", b != nil && b.spent, want)
		}
	}
	steps := []struct {
		do    func()
		spent bool
	}{
		{func() { l.Allow("k") }, false}, // 1 left
		{func() { l.Allow("k") }, true},  // none left
		{func() { l.Allow("k") }, true},  // refused
		{func() { l.Refund("k") }, false},
		{func() { l.Refund("k") }, false}, // full
		{func() { l.Allow("k"); l.Allow("k") }, true},
		{func() { clock = clock.Add(30 * time.Minute); l.Allow("k") }, true}, // 1 refilled, spent
		{func() { l.Refund("k") }, false},
	}
	for _, s := range steps {
		s.do()
		onSpent(s.spent)
	}
}

// The sweep runs before a new bucket is added: run after, it could drop the
// new bucket, which is full, before its first token was counted.
func TestSweepRunsBeforeANewBucket(t *testing.T) {
	l := New(1, time.Hour)
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	for i := 0; i < gcThreshold; i++ {
		l.Allow(fmt.Sprintf("k%d", i))
	}
	clock = clock.Add(2 * gcInterval) // the next new key runs the sweep
	if !l.Allow("new") {
		t.Fatal("new's first should pass")
	}
	if l.Allow("new") {
		t.Error("new's spent token was lost to the sweep")
	}
	checkInvariants(t, l)
}

// At the bound, a candidate that has refilled is forgotten before an older
// one that has not.
func TestEvictionPrefersARefilledBucket(t *testing.T) {
	l := New(2, 2*time.Second, WithMaxKeys(2)) // a token a second
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	l.Allow("older")
	l.Allow("older") // spent, seen at 0 s
	clock = clock.Add(500 * time.Millisecond)
	l.Allow("newer") // one left, seen at 0.5 s
	clock = clock.Add(1100 * time.Millisecond)
	// At 1.6 s older has 1.6 tokens, newer 2.1: full.
	if !l.Allow("third") {
		t.Fatal("third refused")
	}
	if _, ok := l.buckets["newer"]; ok {
		t.Error("the refilled bucket was kept")
	}
	if _, ok := l.buckets["older"]; !ok {
		t.Error("the older bucket, not yet refilled, was forgotten before a refilled one")
	}
	checkInvariants(t, l)
}

// At the bound, with neither candidate refilled, the less recently seen is
// forgotten.
func TestEvictionTakesTheOlderCandidate(t *testing.T) {
	for _, tc := range []struct{ name, older, newer string }{
		{"spent front older", "s", "l"},
		{"live front older", "l", "s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := New(3, 3*time.Second, WithMaxKeys(2)) // a token a second
			clock := time.Unix(1_700_000_000, 0)
			l.now = func() time.Time { return clock }
			use := map[string]int{"s": 3, "l": 2} // s spent, l with one left
			for _, k := range []string{tc.older, tc.newer} {
				for i := 0; i < use[k]; i++ {
					l.Allow(k)
				}
				clock = clock.Add(500 * time.Millisecond)
			}
			clock = clock.Add(700 * time.Millisecond) // s has regained a token; neither is full
			if !l.Allow("third") {
				t.Fatal("third refused")
			}
			if _, ok := l.buckets[tc.older]; ok {
				t.Errorf("%s, the less recently seen, was kept", tc.older)
			}
			if _, ok := l.buckets[tc.newer]; !ok {
				t.Errorf("%s, the more recently seen, was forgotten", tc.newer)
			}
			checkInvariants(t, l)
		})
	}
}

// At the bound, a spent bucket that has regained a token behind a spent front
// that has not is forgotten rather than the new key refused.
func TestEvictionLooksPastASpentFront(t *testing.T) {
	l := New(2, 2*time.Second, WithMaxKeys(2)) // a token a second
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	l.Allow("behind")
	l.Allow("behind") // spent at 0 s
	clock = clock.Add(900 * time.Millisecond)
	l.Allow("front")
	l.Allow("front") // spent at 0.9 s
	clock = clock.Add(50 * time.Millisecond)
	l.Allow("behind") // refused, 0.95 tokens, seen at 0.95 s: now behind front
	clock = clock.Add(100 * time.Millisecond)
	// front has 0.15 tokens, behind 1.05.
	if !l.Allow("third") {
		t.Fatal("third refused, though a spent bucket had regained a token")
	}
	if _, ok := l.buckets["front"]; !ok {
		t.Error("the spent front was forgotten")
	}
	checkInvariants(t, l)
}

// A key forgotten at the bound comes back at the deficit it left: a spray
// cannot reset a victim's bucket. This was a probe of the review: 100 sends
// in six hours against a limit of 20 a day.
func TestForgottenKeyKeepsItsDeficit(t *testing.T) {
	l := New(20, 24*time.Hour, WithMaxKeys(1000))
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	allowed, forgotten, spray := 0, 0, 0
	for step := 0; step <= 36; step++ { // every 10 minutes for 6 hours
		// The victim's address is asked for every 90 minutes, long enough to
		// regain a token and become a candidate to be forgotten.
		if step%9 == 0 {
			if _, ok := l.buckets["victim"]; !ok && step > 0 {
				forgotten++
			}
			for l.Allow("victim") {
				allowed++
			}
		}
		for i := 0; i < 2000; i++ {
			clock = clock.Add(time.Millisecond)
			l.Allow(fmt.Sprintf("spray%d", spray))
			spray++
		}
		clock = clock.Add(10*time.Minute - 2*time.Second)
	}
	if forgotten == 0 {
		t.Fatal("the spray never made the limiter forget the victim, so the test proves nothing")
	}
	// 20 at the start and 20 a day after: 5 in six hours.
	if allowed != 25 {
		t.Errorf("victim allowed %d in six hours against 20 a day; forgotten %d times", allowed, forgotten)
	}
}

// Keys that share a slot never take each other's deficit, so a spray cannot
// push slots to the limit; of two deficits that meet in one slot, the larger
// is kept.
func TestSlotCollisions(t *testing.T) {
	l := New(5, time.Hour, WithMaxKeys(100)) // a token in 12 minutes
	l.nSlots = 1                             // every key in one slot
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	for i := 0; i < 5; i++ {
		l.Allow("victim")
	}
	clock = clock.Add(13 * time.Minute) // a token back: victim may be forgotten
	for i := 0; i < 10_000; i++ {
		clock = clock.Add(time.Millisecond)
		if !l.Allow(fmt.Sprintf("spray%d", i)) {
			t.Fatalf("spray key %d refused: a key took another's deficit", i)
		}
	}
	if _, ok := l.buckets["victim"]; ok {
		t.Fatal("the victim was never forgotten, so the test proves nothing")
	}
	// The spray keys' deficits (one) are smaller than the victim's (about
	// four), so the slot still holds the victim's.
	n := 0
	for l.Allow("victim") {
		n++
	}
	if n > 2 {
		t.Errorf("victim allowed %d after being forgotten, want its one or two", n)
	}
	checkInvariants(t, l)
}

// Allow, Try and Refund from many goroutines at the bound keep the lists and
// the map consistent (run with -race).
func TestConcurrentUseAtTheBound(t *testing.T) {
	l := New(3, 50*time.Millisecond, WithMaxKeys(200))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 5_000; i++ {
				k := fmt.Sprintf("k%d", (i*7+g*131)%2_000)
				switch i % 3 {
				case 0:
					l.Allow(k)
				case 1:
					l.Try(k)
				default:
					l.Refund(k)
				}
			}
		}(g)
	}
	wg.Wait()
	checkInvariants(t, l)
}

// wallStepped returns t, which must carry a monotonic reading, with its wall
// clock moved on by step and its monotonic reading unchanged: what time.Now
// returns after the system clock is stepped. The time package offers no way
// to make one, so this writes the seconds field of its wall word (bits 30 to
// 62 when a monotonic reading is present).
func wallStepped(t time.Time, step time.Duration) time.Time {
	type layout struct {
		wall uint64
		ext  int64
		loc  *time.Location
	}
	(*layout)(unsafe.Pointer(&t)).wall += uint64(step/time.Second) << 30
	return t
}

// A step of the wall clock neither clears nor extends a recorded deficit:
// slot times follow the monotonic clock, as the buckets' times do.
func TestDeficitSurvivesAWallClockStep(t *testing.T) {
	base := time.Now() // carries a monotonic reading
	if s := wallStepped(base, time.Hour); s.Sub(base) != 0 || s.UnixNano()-base.UnixNano() != int64(time.Hour) {
		t.Skip("this runtime lays out time.Time differently; cannot forge a stepped wall clock")
	}
	clock, step := base, time.Duration(0)
	l := New(5, time.Hour, WithMaxKeys(1)) // a token in 12 minutes
	l.now = func() time.Time { return wallStepped(clock, step) }
	for i := 0; i < 5; i++ {
		l.Allow("victim")
	}
	clock = clock.Add(13 * time.Minute) // a token back: victim may be forgotten
	l.Allow("other")                    // forgets the victim, deficit about 3.9
	if _, ok := l.buckets["victim"]; ok {
		t.Fatal("the victim was not forgotten, so the test proves nothing")
	}
	step = 2 * time.Hour // the system clock is stepped forward
	clock = clock.Add(time.Second)
	n := 0
	for l.Allow("victim") {
		n++
	}
	if n != 1 {
		t.Errorf("victim allowed %d after a wall-clock step, want the 1 its deficit leaves", n)
	}
}

// A token refunded to a key is remembered when the key is forgotten again: a
// correct code's refund lowers the deficit the key leaves, so the key comes
// back at what it is owed. The slot is overwritten by the same key's later
// deficit even when it is the smaller, since the bucket began from the slot.
func TestForgottenKeyKeepsItsRefund(t *testing.T) {
	l := New(4, time.Hour, WithMaxKeys(2))
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	forgetV := func() {
		t.Helper()
		for i := 0; i < 10; i++ {
			if _, ok := l.buckets["v"]; !ok {
				return
			}
			clock = clock.Add(time.Millisecond)
			l.Allow(fmt.Sprintf("other%d", i))
		}
		t.Fatal("the limiter never forgot the key")
	}
	l.Allow("v")
	l.Allow("v") // two tokens spent
	forgetV()    // leaves a deficit of 2
	l.Allow("v") // a new bucket, begun from that deficit: 2 tokens, one now spent
	l.Refund("v")
	l.Refund("v") // 3 tokens: one refunded for the attempt made before the key was forgotten
	forgetV()     // leaves a deficit of 1
	got := 0
	for l.Allow("v") {
		got++
	}
	if got != 3 {
		t.Errorf("the key came back with %d tokens, want 3: the deficit it left was 1", got)
	}
}
