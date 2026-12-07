"""summarise.py OUTDIR — the table of a scripts/bench-e2e.sh run.

For each step in OUTDIR/results.txt it prints the rate answered, the
latencies, the failures, and from OUTDIR/samples.txt the server's CPU over
the counted part of the step: the whole machine's busy and steal shares, and
each container's share of one CPU, with the gateway's peak RSS and the load
average at the end of the step.
"""

import sys
from collections import defaultdict

out = sys.argv[1]
res = defaultdict(dict)
order = []
for line in open(f"{out}/results.txt"):
    if "=" not in line:
        continue
    k, v = line.strip().split("=", 1)
    if k.startswith("c_run"):
        print(k, v)
        continue
    for key in ("_start_unix", "_stop_unix", "_load", "_errors", "_refused", "_set_cookie", "_loadgen_cpu_pct"):
        if k.endswith(key) and not any(k.endswith(f"{kind}{key}") for kind in ("guarded", "login", "ownpage", "request", "verify", "all")):
            step = k[: -len(key)]
            res[step][key[1:]] = v
            break
    else:
        for kind in ("all", "guarded", "login", "ownpage", "request", "verify"):
            marker = f"_{kind}_"
            if marker in k:
                step, rest = k.split(marker, 1)
                res[step][f"{kind}_{rest}"] = v
                break
        else:
            continue
    if step not in order:
        order.append(step)

samples = []
for line in open(f"{out}/samples.txt"):
    f = dict(p.split("=", 1) for p in line.split() if "=" in p)
    if "t" not in f:
        continue
    f["t"] = float(f["t"])
    samples.append(f)


def window(a, b):
    w = [s for s in samples if a <= s["t"] <= b]
    if len(w) < 2:
        return None
    s0, s1 = w[0], w[-1]
    c0 = [int(x) for x in s0["cpu"].split(",")]
    c1 = [int(x) for x in s1["cpu"].split(",")]
    d = [y - x for x, y in zip(c0, c1)]
    tot = sum(d) or 1
    secs = s1["t"] - s0["t"]
    o = {
        "busy": 100 * (tot - d[3] - d[4]) / tot,
        "steal": 100 * d[7] / tot,
        "softirq": 100 * d[6] / tot,
        "load": max(float(s["load"]) for s in w),
        "rss": max(int(s["auth_rss"].split(",")[0]) for s in w) / 1024,
        "caddy_mem": max(int(s["caddy_mem"]) for s in w) / 2**20,
    }
    for c in ("caddy", "auth", "whoami"):
        o[c] = 100 * (int(s1[f"{c}_us"]) - int(s0[f"{c}_us"])) / (secs * 1e6)
    return o


hdr = f"{'step':24} {'req/s':>6} {'p50':>7} {'p95':>7} {'p99':>8} {'bad':>5} {'busy%':>6} {'steal':>5} {'sirq':>5} {'caddy':>6} {'auth':>5} {'app':>5} {'rss':>5} {'cmem':>5} {'load':>5} {'gen%':>5}"
print(hdr)
for step in order:
    r = res[step]
    if "start_unix" not in r:
        continue
    w = window(float(r["start_unix"]), float(r["stop_unix"])) or defaultdict(float)
    bad = int(r.get("errors", 0)) + int(r.get("refused", 0))
    print(
        f"{step:24} {r.get('all_rps', '')!s:>6} {r.get('all_p50_ms', ''):>7} {r.get('all_p95_ms', ''):>7} {r.get('all_p99_ms', ''):>8} {bad:>5} "
        f"{w['busy']:6.0f} {w['steal']:5.1f} {w['softirq']:5.1f} {w['caddy']:6.0f} {w['auth']:5.0f} {w['whoami']:5.0f} {w['rss']:5.0f} {w['caddy_mem']:5.0f} "
        f"{r.get('load', '')!s:>5} {r.get('loadgen_cpu_pct', '')!s:>5}"
    )
    for kind in ("login", "ownpage", "request", "verify"):
        if f"{kind}_count" in r:
            print(f"  {kind:22} {r[f'{kind}_rps']:>6} {r[f'{kind}_p50_ms']:>7} {r[f'{kind}_p95_ms']:>7} {r[f'{kind}_p99_ms']:>8} {r[f'{kind}_errors']:>5}  (n={r[f'{kind}_count']})")
