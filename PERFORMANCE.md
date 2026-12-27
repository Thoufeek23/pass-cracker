# Performance

All numbers were measured on the same machine:

- CPU: 12th Gen Intel Core i7-1255U (10 cores, 12 logical processors)
- RAM: 16 GB
- OS: Windows 11 Home
- Rust: cargo 1.97.0, `cargo build --release`

It is a laptop on power with normal background programs open, so the numbers are
a little noisy. Logging was set to `RUST_LOG=warn` throughout and inputs were
made once and reused (warm page cache), so these time computation rather than
disk.

---

## 1. Hashing throughput by algorithm

Whole-process time for `gen-hashes` over 1000 passwords of 8 characters, 1
thread, timed with PowerShell `Measure-Command`.

| Algorithm | Time (s) |
|---|---|
| md5      | 0.035 |
| sha256   | 0.024 |
| sha3-512 | 0.018 |
| scrypt   | 36.28 |

scrypt is ~1000× slower than the others — about 36 ms per password — because it
is deliberately memory-hard (~16 MiB per hash at log N 14, r 8, p 1). For the
other three, 1000 passwords is so little work that the time is mostly process
startup and I/O.

---

## 2. Rainbow tables

### Generation

**Password length** (md5, 10000 seeds, 100 links, 1 thread):

| L | Time (s) |
|---|---|
| 3  | 0.279 |
| 8  | 0.309 |
| 19 | 0.413 |
| 20 | 0.606 |
| 40 | 0.603 |

Time grows slowly with L up to 19 (the reduction does L `u128` divisions by 95),
then jumps ~1.5× at L=20 where the reducer switches to `num::BigUint` and
allocates per reduction. Above 20 it is flat, because `h_int` is at most 128
bits so the BigUint values stay small.

**Algorithm** (L=8, 10000 seeds, 100 links, 1 thread): sha256 0.223 s < md5
0.299 s < sha3-512 0.559 s.

**Chain length** (md5, L=8, 10000 seeds, 1 thread): linear — 10 links 0.082 s,
100 links 0.299 s, 400 links 1.037 s, 800 links 2.019 s. Each chain is exactly
`num_links` hash-plus-reduce steps.

**Threads** (md5, L=8, 100000 seeds, 100 links):

| Threads | Time (s) | Speedup |
|---|---|---|
| 1  | 2.538 | 1.00× |
| 2  | 1.321 | 1.92× |
| 4  | 0.906 | 2.80× |
| 8  | 0.576 | 4.41× |
| 12 | 0.445 | 5.70× |

Near-2× at two threads, then sub-linear. Output is byte-identical at every thread
count.

### Cracking

Crack is **quadratic** in chain length while generation is linear: for one hash
the backward search tries every position `k` from `num_links-1` down to 0, and
each try walks to the end of the chain — about `num_links²/2` steps per hash.

**Chain length** (md5, L=8, 10000 chains, 500 hashes, 1 thread): 100 links
0.674 s, 200 links 2.512 s, 400 links 10.068 s (~3.7–4.0× per doubling, as
expected for quadratic growth). So longer chains mean fewer chains to store for
the same coverage, but every lookup costs more.

**Threads** (md5, L=8, 200 links, 10000 chains, 500 hashes):

| Threads | Time (s) | Speedup |
|---|---|---|
| 1  | 2.577 | 1.00× |
| 2  | 1.330 | 1.94× |
| 4  | 0.898 | 2.87× |
| 8  | 0.593 | 4.35× |
| 12 | 0.466 | 5.53× |

Slightly behind generation at high thread counts: the table and its end-of-chain
HashMap are built on one thread before the workers start, and per-hash cost is
uneven, so equal-size chunks finish at different times.

---

## 3. Networked server

One request is a `client crack` of 1000 md5 hashes against one uploaded table of
20000 chains, 100 links, 3-character passwords — about 1.1 s of cracking on a
single compute thread, so the work dominates connection and startup cost. Each
row is the median of 5 runs; each client is its own process and connection; the
cache is off so no request gets a free answer from an earlier one.

**Compute threads** (async-threads 1, 8 concurrent clients):

| compute-threads | Time (s) | Throughput (req/s) | Speedup |
|---|---|---|---|
| 1  | 8.31 | 0.96 | 1.00× |
| 2  | 4.10 | 1.95 | 2.02× |
| 4  | 2.57 | 3.12 | 3.24× |
| 8  | 1.50 | 5.34 | 5.55× |
| 12 | 1.20 | 6.67 | 6.92× |

Throughput is set by `--compute-threads`. The clean 2× from 1→2 threads is two
independent requests on two fast cores; past that each extra thread helps less
(one request takes ~1.12 s pinned to a performance core versus ~1.8–2.0 s on an
efficiency core).

**Concurrent clients** (compute-threads 4, async-threads 1): a single request is
already split across all 4 compute threads, so throughput starts high (~2.4 req/s
at 1 client) and flattens at ~3.1 req/s by 4 clients; beyond that, extra clients
wait in the job queue and total time grows with client count.

**Async threads** (compute-threads 4, 8 clients): flat at ~2.56 s / ~3.1 req/s
from 1 to 8 async threads. `--async-threads` only sizes the runtime that accepts
connections and moves bytes (~16 KB in, ~40 KB out per request); the cracking
runs on the separate compute pool, so for this CPU-bound workload one async
thread is enough.

**Takeaway:** throughput scales with `--compute-threads` (6.9× at 12 threads),
more clients add nothing once the pool is full, and `--async-threads` does not
matter for CPU-bound cracking.
