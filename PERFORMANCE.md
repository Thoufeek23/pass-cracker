# Performance

## My Laptop Specs

I ran everything on my laptop so the numbers are a bit noisy

- CPU: 12th Gen Intel Core i7-1255U (10 cores, 12 logical processors)
- RAM: 15.7 GB
- OS: Windows 11 Home
- Build: cargo build --release

I did not close other programs or do anything special to the machine.

## How I measured

I timed the whole gen-hashes process with PowerShell Measure-Command so the time includes reading the input, hashing and writing the output file. I ran each algorithm one time only with 1 thread on the same input file. Logging was set to warn so the log output does not get in the way. The input is 1000 passwords with 8 characters each made by gen-passwords.

## Commands to reproduce

```powershell
cargo build --release
$H = ".\target\release\pass-cracker.exe"
$env:RUST_LOG = "warn"

& $H gen-passwords --chars 8 --num 1000 --threads 4 --out-file p1k.txt

foreach ($a in "md5","sha256","sha3-512","scrypt") {
  $t = (Measure-Command { & $H gen-hashes --in-file p1k.txt --out-file o.bin --algorithm $a --threads 1 2>$null }).TotalSeconds
  "$a $t"
}
```

## Results

Input: 1000 passwords, 8 characters each, 1 thread

- md5: 0.035 seconds
- sha256: 0.024 seconds
- sha3-512: 0.018 seconds
- scrypt: 36.28 seconds

## What I noticed

scrypt is way slower than the other three. It took about 36 seconds for 1000 passwords which is around 36 ms per password and the other algorithms were all done in a few hundredths of a second. This makes sense because scrypt is made to be slow and it uses about 16 MiB of memory for every hash (log N = 14, r = 8, p = 1).

For md5, sha256 and sha3-512, 1000 passwords is so little work that the time is mostly starting the program and reading and writing files.

I also built in release mode on purpose because assignment description said that scrypt is about 29 times slower in a debug build.
