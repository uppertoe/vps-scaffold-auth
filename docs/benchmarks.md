# Benchmarks

This page records what the gateway costs to run: the time and memory of its
hot paths in process, and the image under the production limits in
`deploy/docker-compose.yml` (128 MiB of memory, 128 processes, a read-only
root, no capabilities, the nonroot user). It also records the whole chain's
capacity on a small server, measured through Caddy and over TLS from a second
machine ([End to end through Caddy](#end-to-end-through-caddy)), on which
[scaling](scaling.md) rests.

## The finding that matters

Rendering cards concurrently is the one load that approaches the container's
memory limit. Each PDF allocates about 5 MiB and each QR PNG about 2 MiB, and
16 concurrent renderings raised the gateway's peak RSS to between 116 and
133 MiB. At 32 concurrent PDFs the kernel killed the gateway in one run
(OOM-killed, exit code 137), and at 64 concurrent QR images in the other.
Four concurrent renderings peaked at about 70 MiB.

Only an administrator can render a card, and an administrator rarely renders
more than one or two at once. These measurements were taken before the
gateway limited renderings: it now draws at most two at once (G62), and the
image sets `GOMEMLIMIT=100MiB`, below the container's 128 MiB limit.

`/verify` stays well within the limit: 200 concurrent requests for 30 seconds
peaked at 58 to 64 MiB.

## The machine

| | |
|---|---|
| Date | 6 December 2026 |
| Machine | MacBook Air (Mac14,2), Apple M2, 8 cores, 24 GiB, macOS 27.0.1 |
| Docker | Docker Desktop 29.8.2: a Linux VM (7.0.14-linuxkit) with 8 CPUs and 7.7 GiB |
| Go | 1.27.4 |
| Commit | `perf/benchmarks` on `main` at 2002863 |

The load generator and the gateway share the VM's CPUs, so the `/verify`
rates below are bounded by both, and they move with whatever else the
machine is doing. The second container run began with a load average of 13,
after other work on the machine, and its `/verify` numbers are lower for that
reason. A production server has fewer, slower cores, so its rates
will be lower and its memory much the same.

## In process

`go test -bench` with `-benchmem`, the median of three runs. The `/verify`
benchmarks use the test harness's SQLite store on a temporary file, and a
staff domain, a person assignment and a network as in production.

| Benchmark | Time per operation | Memory per operation | Allocations |
|---|---|---|---|
| `/verify`, a person session (`BenchmarkVerifyPerson`) | 4.2 µs | 4.1 KiB | 42 |
| `/verify`, a role guard (`BenchmarkVerifyRoleGuard`) | 4.5 µs | 4.2 KiB | 44 |
| `/verify`, a network reader (`BenchmarkVerifyNetworkReader`) | 5.3 µs | 3.3 KiB | 31 |
| A code request (`BenchmarkRequestCode`) | 387 µs | 58 KiB | 408 |
| A code check that signs in (`BenchmarkCheckCode`) | 674 µs | 14 KiB | 265 |
| A card's PDF, A5 with a logo (`BenchmarkCardPDF`) | 7.4 ms | 5.1 MiB | 4,568 |
| A card's QR PNG at 1,024 pixels (`BenchmarkCardQRPNG`) | 6.1 ms | 2.1 MiB | 765 |

A code request and a code check each write to SQLite, which accounts for most
of their time; the mail is sent off the request and is not counted.

## In the container

`scripts/bench-container.sh`, run twice. The seeded database holds one staff
domain, a person with a role of their own, a network, a session for each and
an administrator's session.

| | Run 1 | Run 2 |
|---|---|---|
| Image size (arm64) | 31.1 MiB | 31.1 MiB |
| Start to the first 200 from `/healthz`, empty database | 263 ms | 340 ms |
| Start to the first 200 from `/healthz`, seeded database | 205 ms | 370 ms |
| Idle RSS, 20 s after start | 34.5 MiB | 32.3 MiB |

Docker reports a container healthy at its first health check after
`/healthz` answers, so with the compose file's 15-second interval and
10-second start period it reports healthy up to 15 seconds later than these
times.

### `/verify` under load

There were 200 concurrent requests for 30 seconds, sent in turn as a person,
a role guard and a network reader, with no errors in either run.

| | Run 1 | Run 2 |
|---|---|---|
| Requests a second, all three kinds | 125,246 | 92,623 |
| p50 latency | 0.92 ms | 1.25 ms |
| p99 latency | 8.6 ms | 11.5 ms |
| Slowest request | 49 ms | 73 ms |
| Peak RSS | 64.1 MiB | 57.6 MiB |
| RSS afterwards | 54.9 MiB | 48.6 MiB |

The three kinds had the same latency to within 0.1 ms in both runs.

### Rendering cards concurrently

An administrator's card PDF and QR PNG were requested concurrently, each
level for 15 seconds, on a freshly started gateway. The peak is the largest
RSS sampled every 50 ms and the process's own peak (VmHWM), whichever is
larger.

| Concurrent | PDF a second (run 1 / run 2) | PDF p99 | QR PNG a second | QR PNG p99 | Peak RSS (run 1 / run 2) |
|---|---|---|---|---|---|
| 1 | 147 / 144 | 9 ms | 173 / 167 | 9 ms | 49 / 49 MiB |
| 4 | 474 / 393 | 14 / 17 ms | 562 / 442 | 13 / 17 ms | 71 / 70 MiB |
| 16 | 694 / 448 | 54 / 102 ms | 800 / 633 | 56 / 78 ms | 116 / 133 MiB |
| 32 | 647 / killed | 119 ms / – | 689 / – | 165 ms / – | 135 MiB / killed |
| 64 | 453 / – | 386 ms / – | killed / – | – | 139 MiB / – |

RSS counts the binary's mapped pages, which the kernel can reclaim, so a
reading a little above 128 MiB is possible before the kill.

## The process log and the decision log

Measured on 6 December 2026, on `feat/structured-logs`, with the container
benchmark's gateway limited to one CPU (`docker run --cpus 1`, as on the
production servers) and every other setting as above. The machine was busy
with other work throughout (a load average between 8 and 45), so a single
run's rate moved by up to half between runs of the same build; only pairs
run one after the other are compared below.

At one CPU, `main` before the change answered 50,147 requests a second at a
p99 of 52 ms in a quiet moment, and between 23,320 and 23,852 in busier ones.
The branch with the decision log off answered between 15,777 and 51,270, and
in the two quiet pairs 45,237 and 51,270: the move to `log/slog` costs
nothing measurable on `/verify`, which writes no process log on its way.

| Pair | Off: req/s, p99 | `LOG_DECISIONS=all`: req/s, p99 | Change in rate |
|---|---|---|---|
| Quietest pair | 45,237, 53.7 ms | 43,881, 53.1 ms | −3% |
| Earlier pair | 23,247, 58.8 ms | 19,800, 68.1 ms | −15% |
| Later pair | 51,270, 51.8 ms | 35,590, 56.2 ms | −31% |

In process, with `-cpu 1` so that the writer's work counts against
`/verify`, a person's `/verify` took 5.7 µs with the decision log off and
6.9 µs with it on (`BenchmarkVerifyPerson` and
`BenchmarkVerifyPersonDecisionLog`, medians of three), with 4 more
allocations. The extra 1.2 µs is formatting the record, hashing the subject
and handing it to the writer, about a fifth of the request's own CPU time.

Each decision record is about 196 bytes. At the quiet pair's rate the log
grows by 8.6 MB a second, or about 31 GB an hour, and Docker's `local` log
driver on the test machine kept only the last 80 MB, about 9 seconds of
load. No decision was left out by a full buffer in any run: the writer kept
up at every rate measured. On a production server the journal and Docker
share the gateway's single CPU, so their cost of writing the records adds to
the figures above, which this machine, with eight CPUs, does not show.

The cost is above the 10% the change allowed for, and the volume is more
than a small server's journal should take, so the decision log is a setting,
`LOG_DECISIONS=all`, off by default.

## How to reproduce

```sh
# In process
go test ./internal/server/ ./internal/breakglass/ -run '^$' -bench . -benchmem -count 3

# In the container (needs Docker and Go; takes about five minutes)
scripts/bench-container.sh

# The decision log's cost, at one CPU
go test ./internal/server/ -run '^$' -bench 'BenchmarkVerifyPerson' -benchmem -count 3 -cpu 1
```

The one-CPU container runs used a local copy of the script with
`--cpus 1` added to `docker run`, and `LOG_DECISIONS=all` added to the
gateway's settings for the runs with the decision log on.

The script builds the image and a load generator (`cmd/benchload`) for the
image's architecture. It starts the gateway as `deploy/docker-compose.yml`
does, then stops it and seeds sessions, roles and a card with the gateway's
own store code. The load generator runs in a container that shares the
gateway's network and process namespaces, so it reaches `/verify` on
`127.0.0.1:8080` and reads the gateway's memory from `/proc/1/status`. It
reaches the gateway without Caddy, so the latencies leave out Caddy's own
work. `BENCH_CONCURRENCY`, `BENCH_DURATION`, `BENCH_CARD_LEVELS` and
`BENCH_CARD_DURATION` change the load; the script's header lists them.

## The ML-DSA-87 assertion

Measured on 7 December 2026, on `feat/mldsa-signed-identity`, in process with
`-cpu 1 -benchmem`, the median of five runs, on the machine above. The load
average was 2.3 when the run began and 2.8 when it ended, against 8 cores.
An earlier run at a load average above 100 gave times several times longer
and the same ratios. The run preceded the single flight for concurrent misses, which
changes only what a miss does; a hit takes the same one lock and lookup.

| Benchmark | Time per operation | Memory per operation | Allocations |
|---|---|---|---|
| Mint an Ed25519 assertion (`BenchmarkMintEd25519`) | 20 µs | 2.5 KiB | 11 |
| Mint an ML-DSA-87 assertion, hedged (`BenchmarkMintMLDSA87`) | 466 µs | 26 KiB | 13 |
| A note from the cache (`BenchmarkMintMLDSA87Cached`) | 0.044 µs | 0 | 0 |
| Verify an Ed25519 signature (`BenchmarkVerifyEd25519`) | 40 µs | 0 | 0 |
| Verify an ML-DSA-87 signature (`BenchmarkVerifyMLDSA87`) | 173 µs | 0 | 0 |
| `/verify` for a person, unsigned (`BenchmarkVerifyPerson`) | 5.0 µs | 4.1 KiB | 43 |
| `/verify` for a person, Ed25519 (`BenchmarkVerifyPersonEd25519`) | 26 µs | 6.3 KiB | 54 |
| `/verify` for a person, both keys, cached (`BenchmarkVerifyPersonBothKeys`) | 26 µs | 6.3 KiB | 54 |

Signing with ML-DSA-87 costs about 23 times what Ed25519 does, and verifying
about 4 times. Signed on every admission, the ML-DSA-87 note would make a
signed `/verify` about 19 times dearer. From the note cache, which serves every
admission but the first in each 45 seconds for one app, identity, role set
and kind of reader, the second assertion adds nothing measurable: the two
signed `/verify` benchmarks take the same time and allocate the same. A cache miss costs one ML-DSA-87 signature, about half a
millisecond, and concurrent misses for the same claims share one signature.

Today's production `/verify`, which signs Ed25519 on every admission, spends
about four fifths of its time signing.

The size of the answer grows by the note, about 6.5 KB per admission; Caddy
copies it to the app on the internal network.

## End to end through Caddy

Measured on 7 December 2026, between 12:28 and 13:10 UTC, on two Hetzner
drill boxes in Helsinki (hel1), both deleted afterwards. The gateway was
built from `main` at 3f612e9. The test used Caddy 2.11.7; Machine, the
platform (vps-base-template), now pins Caddy 2.11.9.

| | Server under test | Load generator |
|---|---|---|
| Type | `cpx12`: 1 shared AMD vCPU, 2 GB, like the smallest production server | `cpx22`: 2 shared AMD vCPUs, 4 GB |
| Software | Ubuntu, kernel 6.8, Docker 29.1.3, Caddy 2.11.7, the gateway's image | `benchload e2e` |

### Method

The server ran Caddy, the gateway and an app (`traefik/whoami`, which echoes
the request) in Docker, from `scripts/bench-e2e/compose.yml`. Caddy loaded
the production `deploy/auth.caddy` unchanged, and each of five sites
imported the `role` guard for an app of its own. Every site, the gateway's
own included, carried the preamble the scaffold's route renderer writes on
the servers: compression, the JSON access log to a rolled file with its token
filter and user attribution, and the security headers. TLS used Caddy's
internal CA. The gateway ran under the production limits (128 MiB, 128
processes, a read-only root, no capabilities) with an Ed25519 signing key and
its key set, and, in one scenario, an ML-DSA-87 key as well. It used the log
mail backend so the load could read each code, which the gateway allows only
with `COOKIE_INSECURE=true`; that changes the cookies' names and attributes
and nothing else. The limits per client address were raised, because every
sign-in came from the one generator.

The database held 10,000 sessions for people at a staff domain that held
the User role of all five apps. Each had been renewed at a random moment in
the half hour before and last seen in the five minutes before, so that
renewals and last-seen writes fell due at a steady rate rather than all at
once. Before the first step at each session count, the generator sent one
request for every session, not counted, so that each session's first
last-seen write fell outside the counted load.

The generator sent HTTPS over HTTP/1.1 to the server's public address, with
at most 64 connections to each site, and 2% of requests closed their
connection, so that the next opened a new one (with TLS resumption, as a
browser would). Each request named a session and an app at random, which is
the worst case for anything cached per person and app. Each step ran for
5 seconds uncounted and 20 seconds counted. In the stepped runs the
generator sent requests at a fixed rate whether or not earlier ones had been
answered, and counted each latency from when the request was due, so a
server that falls behind is charged for its queue. The flat-out runs kept 32
or 128 requests in flight. A sampler on the server read the CPU time of each
container's cgroup, the machine's CPU counters, the load average and the
gateway's RSS every second.

A first attempt allowed 2,000 connections to each site. When the server
briefly fell behind, the generator opened hundreds of new TLS connections at
once, Caddy's RSS reached 238 MiB (its production limit is 256 MiB), and the
tail latencies measured the storm of handshakes rather than the server. That
attempt is not reported.

The `fine`, `nolog` and `gc` phases were added to `scripts/bench-e2e.sh`
after the main pass and ran against the stack copied to the server for it.
That copy had the same configuration, with the access log written inline in
the preamble rather than as a snippet of its own.

### Scenario A: guarded requests

Each request is a guarded page of one of the five apps, with a valid session.
The highest rate at which p99 stayed under 50 ms, and the most answered
flat out, were as follows.

| Sessions | Rate held | p50 | p95 | p99 | CPU busy | First rate tried above it | Flat out, 32 in flight | Flat out, 128 in flight |
|---|---|---|---|---|---|---|---|---|
| 500 | 400/s | 2.0 ms | 3.6 ms | 9.7 ms | 49% | 600/s: p99 219 ms | 1,072/s, p99 70 ms | 1,073/s, p99 192 ms |
| 2,000 | 400/s | 2.2 ms | 11.9 ms | 34 ms | 58% | 450/s: p99 216 ms | 888/s, p99 84 ms | 861/s, p99 241 ms |
| 10,000 | 300/s | 3.9 ms | 13.9 ms | 34 ms | 53% | 400/s: p99 601 ms | 556/s, p99 326 ms | 736/s, p99 657 ms |

The 10,000-session figure at 300 a second comes from the collector's run
below, with the collector's trace on; at 200 a second in the main run the
p99 was 31 ms. No request failed in any step of scenario A.

The limiting resource is the one CPU, and Caddy uses the largest share of it. Flat out at
500 sessions, Caddy used 53% of the CPU, the app 24%, and the gateway 18%,
about 0.49 ms, 0.22 ms and 0.17 ms of CPU a request. At 10,000 sessions the
gateway's share rose to 26%, about 0.47 ms a request, and Caddy's and the
app's costs a request rose by about a third as well. The garbage collector
is not the cause (see below), and nothing on the gateway's `/verify` path
scans the sessions, so the cause is not established. The gateway's RSS stayed
between 52 and 77 MiB with the Ed25519 key alone.

Above the rates held, the median stayed near 2 ms while p99 rose to several
hundred milliseconds, and not steadily: at 2,000 sessions, 450, 500 and 550
a second gave p99s of 216, 524 and 90 ms. The tail comes from stalls of up to
about a second, not from a server that is simply full. One source is the
access log, which at these rates reached its 20 MiB roll every 30 to 40
seconds and was then compressed on the same CPU. Another was not attributed:
for several seconds at a time, CPU time outside the three containers rose to
between 35% and 50%, most of it system time.

### Caddy's access log

With the access log removed from the preamble, at 2,000 sessions:

| | Log on | Log off |
|---|---|---|
| 400/s: p50, p99 | 2.2 ms, 34 ms | 2.0 ms, 7.7 ms |
| 400/s: CPU busy | 58% | 48% |
| 600/s: p99 | 117 ms | 573 ms |
| Flat out, 32 in flight | 888/s, p99 84 ms | 1,350/s, p99 55 ms |

The production access log costs about a third of the server's capacity for
guarded requests. The stalls above 450 a second remain without it.

### New connections and TLS

Flat out at 2,000 sessions with 64 requests in flight:

| Requests on a new connection | Answered | p99 | Caddy's CPU | Soft interrupts |
|---|---|---|---|---|
| None | 867/s | 143 ms | 52% | 11.5% |
| 2% | 1,048/s | 121 ms | 54% | 11.7% |
| All (with TLS resumption) | 550/s | 204 ms | 67% | 20.8% |

A new connection for every request halves the capacity. The first two rows
differ by less than consecutive runs of the same step did in this session
(1,072 and 888 a second, flat out, at 500 and 2,000 sessions), so they show
no effect of the 2% of new connections.

### ML-DSA-87

At 2,000 sessions with both keys, the server held 200 a second at a p99 of
77 ms (p50 5.8 ms, p95 39 ms), and fell far behind at 400. Flat out it
answered 365 a second with 32 in flight and 392 with 128, about 40% of the
Ed25519 figure. The gateway used 42% to 45% of the CPU, and its RSS reached
103 MiB of the container's 128 MiB. The note cache holds 1,024 notes, and
2,000 people across five apps make 10,000 sets of claims, so at this spread
most admissions signed a new note. A person's requests usually come in bursts
on one app, which the cache serves, so this is the worst case.

### The garbage collector

With `GODEBUG=gctrace=1` at 300 a second, the gateway collected 7 times in 25
seconds at 500 sessions and 13 times at 10,000, with 15 to 22 MB live and a
goal near 30 MB, at well under 1% of the CPU. With `GOMEMLIMIT` off, the
10,000-session run gave the same results as with it (200 a second at a p99
of 34 ms; flat out 602 and 771 a second).

### Scenario B: a realistic mix

At 10,000 sessions, 98% guarded requests, 0.75% the sign-in page, 0.75% the
page of your own sessions, and 0.25% the start of a sign-in by code, which is
two requests: the code request and the code.

| Rate | p50 | p95 | p99 | CPU busy | Code request p50 | Code p50 | Failures |
|---|---|---|---|---|---|---|---|
| 200/s | 4.4 ms | 8.4 ms | 20 ms | 47% | 4.1 ms | 12 ms | none |
| 400/s | 4.3 ms | 38 ms | 91 ms | 66% | 7.5 ms | 16 ms | none |
| 600/s | 1.2 s | 2.7 s | 9.2 s | 89% | 1.8 s | 7.2 s | 12 of 33 sign-ins |
| Flat out, 32 in flight: 692/s | 34 ms | 139 ms | 243 ms | 94% | 78 ms | 157 ms | none |

The mix holds a p99 under 50 ms at 200 a second and not at 400. Each sign-in
writes to the database several times, and the page of your own sessions
copies every live session to find the person's own, so both cost more than
a guarded request.

### Scenario C: the cold start

With about 10,100 sessions stored, the time from `docker compose start auth`
to the first 200 for a guarded request through Caddy was 748, 539 and 477 ms
in three runs.

### What skews these numbers

- The app shared the one CPU, and used about a quarter of it at saturation.
  A real app may cost more or less.
- The generator used at most 42% of one of its two CPUs, and 94% of one in
  the step where every request opened a new connection, so it did not limit
  the server.
- The vCPUs are shared. The kernel reported no steal time. The server's
  one-minute load average stayed between 0.7 and 3.8.
- Browsers use HTTP/2 or HTTP/3, and hold one connection each. The generator
  used HTTP/1.1 and at most 64 connections to each site.
- The sessions and apps were chosen uniformly at random, which is the worst
  case for the note cache and the best case for spreading writes.
- Each step was short, and consecutive runs of the same load differed by up
  to a fifth.

### How to reproduce

```sh
SUT_SSH_CONFIG=... SUT_HOST=... SUT_IP=... GEN_SSH_CONFIG=... GEN_HOST=... \
  scripts/bench-e2e.sh OUTDIR
python3 scripts/bench-e2e/summarise.py OUTDIR
```

The script needs two fresh, disposable Ubuntu machines reachable as root
over SSH, and Go and Python 3 on the machine it runs from; this run used two
of the platform's drill boxes (vps-base-template's `scripts/drillbox`), held
for 42 minutes at a cost of US$0.06. It installs Docker on the server under
test, builds the gateway's image there from the checkout, and leaves both
machines as they are, so delete them afterwards.

Pass `PHASE` names after `OUTDIR` to run some of the phases; the default is
all of them, in this order:

| Phase | What it does |
|---|---|
| `setup` | Installs Docker, builds and starts the stack, and seeds 10,000 sessions. |
| `a` | Sends guarded requests at 500, 2,000 and 10,000 sessions. |
| `fine` | Runs 2,000 sessions at the rates between the ramp's steps. |
| `nolog` | Runs scenario A at 2,000 sessions with Caddy's access log off. |
| `gc` | Measures the collector's work at 500 and 10,000 sessions, then runs scenario A at 10,000 without `GOMEMLIMIT`. |
| `tls` | Runs flat out with none, 2% and all requests on a new connection. |
| `mldsa` | Runs scenario A at 2,000 sessions with an ML-DSA-87 key as well. |
| `b` | Runs the realistic mix at 10,000 sessions. |
| `c` | Measures the cold start, three times. |
| `collect` | Stops the sampler and fetches its samples. |

Each step's results are appended to `OUTDIR/results.txt` as key=value lines,
and the server's one-second samples are fetched to `OUTDIR/samples.txt`;
`scripts/bench-e2e/summarise.py` prints the table from the two. These
settings are optional:

| Setting | Meaning |
|---|---|
| `BENCH_RATES` | The open-loop rates to try in turn, per second. |
| `BENCH_FINE_RATES` | The rates of the `fine` phase (`450 500 550`). |
| `BENCH_STEP` | How long each step is counted (`20s`), after 5 s not counted. |
| `BENCH_SESSIONS` | The session counts for scenario A (`500 2000 10000`). |

The load generator, `cmd/benchload`, has three subcommands: `seedmany -db
PATH -n N -apps K` seeds N people's sessions and prints their tokens;
`codes -listen ADDR` reads the gateway's log on standard input and serves
the codes it mailed; and `e2e -addr IP:443 ...` sends guarded requests, or
the realistic mix, at a rate or flat out.
