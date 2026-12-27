# pass-cracker

A password-hashing and rainbow-table toolkit written in Rust, with a networked
cracking server. It generates passwords, hashes them with several algorithms,
builds and dumps rainbow tables, and cracks hashes either locally or against a
multi-client TCP server that keeps uploaded tables in memory.

Everything is built from scratch on top of the standard library and the
RustCrypto hash crates: the file formats, the wire protocol, the reduction
function, and all of the threading. No framework does the heavy lifting.

## Workspace

The project is a Cargo workspace of four crates:

- **`pass-cracker-core`** (`core/`) — the library: password generation, hashing,
  the hash-file and rainbow-table binary formats, the reduction function,
  cracking, and the wire protocol. All of the logic lives here so it can be
  called directly and shared by the server and the client.
- **`pass-cracker-cli`** (`cli/`) — builds the `pass-cracker` binary. It only
  parses arguments, sets up logging, and reports errors.
- **`pass-cracker-server`** (`server/`) — the async (tokio) TCP server, the
  compute thread pool, the in-memory table store, and an optional cache.
- **`pass-cracker-client`** (`client/`) — a small synchronous TCP client used by
  the `client` subcommand.

## Build

```
cargo build --release
```

The binary is `target/release/pass-cracker` (`pass-cracker.exe` on Windows).
Build in release mode for anything you time — scrypt is roughly 29× slower in a
debug build.

## Usage

### Local commands

```
pass-cracker gen-passwords --num 100000 --chars 8 --threads 4 --out-file passwords.txt
pass-cracker gen-hashes --in-file passwords.txt --out-file hashes.bin --algorithm sha256 --threads 4
pass-cracker dump-hashes --in-file hashes.bin

pass-cracker gen-rainbow-table --in-file seeds.txt --out-file table.bin --num-links 100 --algorithm md5 --threads 4
pass-cracker dump-rainbow-table --in-file table.bin
pass-cracker crack --in-file table.bin --hashes hashes.bin --out-file results.txt --threads 4
```

Defaults: `--chars` 4, `--threads` 1, `--algorithm` md5, `--num-links` 5. For
`gen-passwords` only `--num` is required, and without `--out-file` the passwords
go to stdout. Logs go to stderr, so piping stdout is always safe. Supported
algorithms are md5, sha256, sha3-512, and scrypt; rainbow tables support the
first three (scrypt is deliberately not reversible this way).

### Networked cracking

Run a server that holds uploaded rainbow tables in memory and cracks hashes
against all of them:

```
pass-cracker server [--bind 127.0.0.1] [--port 2025] [--compute-threads 1] [--async-threads 1] [--cache-size BYTES]
pass-cracker client upload --server 127.0.0.1:2025 --in-file table.bin --name demo
pass-cracker client crack  --server 127.0.0.1:2025 --in-file hashes.bin --out-file results.txt
```

The server runs until it is killed. If `--cache-size` is omitted or 0 the cache
is off.

## Design highlights

- **Threading, no threading crate.** `--threads N` spawns real workers with
  `std::thread::scope`. `gen-passwords` uses a batched producer/consumer design:
  scoped workers build buffers of up to 4096 passwords and send them down an
  `mpsc` channel to a single writer, with no locks and nothing to deadlock. A
  failed writer drops the receiver, which stops every worker on its next send.
  `gen-hashes`, table generation, and cracking split the work into one chunk per
  thread and join in input order, so output is identical for any thread count.

- **One generic hashing path.** md5, sha256, and sha3-512 all go through a single
  `digest<D: Digest>` function via the RustCrypto `Digest` trait; scrypt is the
  one special case (fixed parameters: log N 14, r 8, p 1, 64-byte output).

- **Rainbow tables beyond 19 characters.** The reduction uses `u128` for password
  lengths 1–19 and switches to `num::BigUint` at 20 and above (where 95^L no
  longer fits in 128 bits), supporting any length the one-byte field allows.

- **Async server with a separate compute pool.** Each connection is its own tokio
  task, so a slow client never blocks the others. Cracking runs on a fixed pool
  of exactly `--compute-threads` OS threads off the async runtime, and each
  request is split into one job per thread so a single large request can use the
  whole pool. Tables are kept in an `Arc<RwLock<Vec<Arc<TableSearcher>>>>`; a
  crack copies the handles under the read lock and releases it before computing,
  so the lock is never held during cracking.

- **Robust wire protocol.** Length-prefixed, big-endian binary frames
  (`core/src/wire.rs`), shared by server and client so both always agree. A bad
  frame returns a one-byte error status with a message and the server stays up; a
  declared payload over 1 GiB is refused before anything is allocated.

- **Real error types everywhere.** `pass-cracker-core` defines a `thiserror`
  enum; the CLI uses `anyhow` to add context (which file, which step). `unwrap`
  and `expect` are denied crate-wide, with no `#[allow(...)]`, and the code is
  clean under `cargo clippy --all-targets -- -D warnings`.

## File formats

- **Hash file:** `VERSION (1) | ALGORITHM_LEN (1) | ALGORITHM (ASCII) |
  PASSWORD_LEN (1)`, followed by fixed-width hashes back to back.
- **Rainbow table:** `MAGIC ("rainbowtable", 12) | VERSION (1) | ALGORITHM_LEN (1)
  | ALGORITHM | PASSWORD_LEN (1) | CHARSET_SIZE (u128) | NUM_LINKS (u128) |
  ASCII_OFFSET (1) | REDUCTION (1)`, followed by start/end chain pairs.
- **Wire frames:** see `core/src/wire.rs`, which defines and documents the
  length-prefixed request and response layouts.

## Reproducible checks

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo doc --document-private-items --no-deps
cargo test --release
```

See [PERFORMANCE.md](PERFORMANCE.md) for benchmarks: per-algorithm hashing
throughput, rainbow-table generation and cracking scaling, and server throughput
versus compute threads, clients, and async threads.
