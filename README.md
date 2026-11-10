# Project 1 - Pass-Cracker

## How to build and run

I build with cargo build --release and the binary is target/release/pass-cracker. I always build in release mode for anything I time and I run cargo test --release as well because scrypt takes about 1.4 seconds per hash in a debug build.

The program has three subcommands.

pass-cracker gen-passwords --num 100000 --chars 8 --threads 4 --out-file passwords.txt
pass-cracker gen-hashes --in-file passwords.txt --out-file hashes.bin --algorithm sha256 --threads 4
pass-cracker dump-hashes --in-file hashes.bin

For gen-passwords only --num is required. --chars defaults to 4, --threads defaults to 1 and without --out-file the passwords go to stdout. For gen-hashes, --in-file and --out-file are required, --algorithm defaults to md5 and --threads defaults to 1. dump-hashes only needs --in-file. Logs go to stderr so piping stdout is always safe.

## How I laid out the workspace

I made a cargo workspace with two crates(As per the assignment requirement). The core crate is the library pass-cracker-core and it has all of the logics password generation, hashing, the file format and the errors. The cli crate builds the binary named pass-cracker and it only parses arguments, sets up logging and reports errors. I did it this way because the logic can then be tested by calling them directly.

## gen-passwords

I wrote this first because I needed input for everything else. It writes --num random passwords (the input we get), one per line with a single \n, each --chars characters long. I take every character independently from byte 32 to 126 (The 95 ASCII characters the assignment req says), using the rand crate. clap checks that --chars is between 1 and 255 and that --num and --threads are greater than 0 and the library checks again so it is safe to use from other code.

For --threads I wanted to really use that many threads. I used std::thread::scope to spawn the workers and I split the passwords as evenly as I could each worker gets num / workers and the first few get one extra. I never spawn more workers than passwords. Each worker builds batches of up to 4096 passwords in a byte buffer and sends each batch down an mpsc channel. The calling thread is the only one that writes to the output.

I chose this design because there is no shared mutable state so I do not need an Arc or a Mutex and there is nothing to deadlock. Sending whole batches instead of single passwords keeps the channel from becoming the bottleneck. The order of random passwords does not matter so no worker wil be waiting for another. One thing I had to get right was dropping the original sender after the workers are spawned since the writer loop only ends when every sender is gone. If the writer fails (like full disk) it returns early and drops the receiver which makes each worker's next send fail so they all stop quickly. Every worker is also joined so a panic turns into a WorkerPanicked error instead of disappearing. This shared code is in core/src/thread_helpers.rs.

## gen-hashes

This reads one password per line and writes the hash file. I read lines with BufRead::lines which treats the final newline as the end of the last line so gen-hashes accepts my own gen-passwords output without a empty password at the end.

The length of the first password becomes the length of every password. If a later line has a different length I return an error that names the line number and the program exits with a nonzero status and no panic. A first line longer than 255 bytes is an error too because the length has to fit in the one-byte PASSWORD_LEN field. An empty input is not an error I write a complete header with PASSWORD_LEN set to 0 and an empty data section and I log a warning. I read and validate the whole input before I create the output file so bad input can never truncate a hash file that already exists.

For threads I took a different approach than in gen-passwords. The list of passwords is known up front so I split it into one chunk per thread and each scoped thread hashes its own chunk into its own buffer and returns it. I spawn all the workers first and only then join them. I write the header and then the buffers in order. The format allows any hash order but I chose to keep the input order because it makes the output deterministic and easier to debug. I also hash everything before writing so an error in a worker does not leave a half-written hash section.

For the algorithms I wrote one generic function digest<D: Digest> which handles md5, sha256 and sha3-512 through the RustCrypto Digest trait so there is no copy pasted branch per algorithm. The Algorithm enum just picks the type to use. Scrypt does not implement Digest so it is the one separate case. I followed the assignment requirement exactly: log N 14, r 8, p 1, a 64-byte output and a fixed all-zero 16-byte salt. I wrote those numbers into constants instead of using the crate's defaults because the defaults change and would stop matching the samples. The salt is all 0 which is weak and I used it because it keeps every hash the same width as per assignment requirement and what you said in the class.

## dump-hashes and the file format

The hash file starts with a header made of four parts a version byte (always 1), a byte for the length of the algorithm name, the lowercase ASCII algorithm name, and a byte for the password length. The hashes follow immediately back to back with no padding. Their widths are fixed by the algorithm 16 bytes for md5, 32 for sha256, and 64 for sha3-512 and scrypt. I like this format because the reader can just loop over fixed-size records and the number of hashes is the data size divided by the width.

dump-hashes prints VERSION, ALGORITHM and PASSWORD LENGTH lines and then each hash as lowercase hex one per line. I wrote the hex encoding myself with a lookup table and a reused line buffer so no allocation happens per hash.

The reader rejects a version other than 1, a name that is not valid UTF-8, an unknown algorithm, and a file that ends inside the header. If the data section ends in the middle of a hash it reports TruncatedData with the sizes (like "3 of 16 bytes") instead of silently dropping the tail.

## Errors and logging

I split errors the same way as the crates. The library has its own PassCrackerError enum made with thiserror with a variant for each failure (I/O, invalid parameter, length mismatch, too-long password, unknown algorithm, bad header, truncated data, scrypt errors and worker panics). In the CLI I use anyhow so that main returns a Result and each failure gets context like which file could not be opened. The whole chain of causes is printed and the exit code is nonzero. I put #![deny(clippy::unwrap_used, clippy::expect_used)] at the top of both lib.rs and main.rs, because I wanted the compiler to force me to handle every error instead of panicking (This was also mentioned in the assignment requirement).

For logging I used tracing. I log things like "read passwords" and "wrote hashes" at info, the parameters of each run at debug and the empty-input case at warn.

## Testing

I checked my output against the shipped samples by hand the same way the assignment requirement says. I ran gen-hashes on samples/passwords.txt with each algorithm, ran dump-hashes on the result and compared it with the sample dump file after sorting both sides with sort | diff. There are also doctests on the main entry points which cargo test runs. Before all the commits I ran:

cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo doc --document-private-items --no-deps
cargo test --release

## Crates I used

- clap (with derive) in cli: subcommands and options, with validation at parse time and a generated --help.
- anyhow, in cli: top-level error handling with context
- thiserror, in core: defines PassCrackerError with #[from] conversions
- tracing, in core and cli: leveled logging
- tracing-subscriber (with env-filter) in cli: prints the logs to stderr and lets RUST_LOG choose the level
- rand, in core: random password characters
- md-5, sha2 and sha3, in core: the md5, sha256 and sha3-512 algorithms, all through the Digest trait
- scrypt, in core: the scrypt algorithm
- hex, in core: used in the doctests to compare digests

I did not use any threading crate. --threads N spawns N threads with std::thread::scope

## Rubric items I attempted

I attempted all of them:

- The program compiles and the workspace is laid out as specified (binary pass-cracker in cli/, library pass-cracker-core in core/)
- gen-passwords with --chars, --num, --threads and --out-file, with real worker threads
- gen-hashes with --in-file, --out-file, --algorithm and --threads, with real worker threads, and output that matches the samples under dump-hashes | sort | diff
- All four algorithms: md5, sha256, sha3-512 and scrypt
- dump-hashes output matching the sample transcripts
- One generic hashing path (digest<D: Digest> in core/src/algorithm.rs), with scrypt as the only non-Digest case
- No clippy warnings with cargo clippy --all-targets, and no #[allow(...)]
- Real error types in core, real handling in cli, and the unwrap_used`/`expect_used deny attributes
- Documentation for cargo doc --document-private-items --no-deps, with # Errors sections and doctests
- Logging with tracing at sensible levels
- PERFORMANCE.md, with timings for each algorithm from a release build
- Cool factor: I would point to the batched channel design in gen-passwords where scoped workers send whole buffers to a single writer with no locks and where a failed writer stops every worker by dropping the receiver. I also wrote the hex dump and the strict file reader by hand
