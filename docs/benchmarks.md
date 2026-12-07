# Benchmarks

This page records what the gateway costs to run: the time and memory of its
hot paths in process, and the image under the production limits in
`deploy/docker-compose.yml` (128 MiB of memory, 128 processes, a read-only
root, no capabilities, the nonroot user).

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
