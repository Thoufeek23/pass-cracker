#![deny(clippy::unwrap_used, clippy::expect_used)]
//! The main code generate passwords hash them and dump hash files

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::PathBuf;

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use pass_cracker_core::{dump_hashes, generate_passwords, hash_passwords, Algorithm, PasswordList};
use tracing_subscriber::EnvFilter;

/// Generate and crack password hashes
#[derive(Parser, Debug)]
#[command(name = "pass-cracker", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Generate random printable-ASCII passwords
    GenPasswords {
        /// Characters per password
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..))]
        chars: u8,
        /// How many passwords to generate
        #[arg(long, value_parser = parse_positive)]
        num: usize,
        /// Number of worker threads
        #[arg(long, default_value_t = 1, value_parser = parse_positive)]
        threads: usize,
        /// Output file path
        #[arg(long)]
        out_file: Option<PathBuf>,
    },
    /// To hash a file of passwords into a binary hash file
    GenHashes {
        /// Plaintext passwords
        #[arg(long)]
        in_file: PathBuf,
        /// OUtput hashfile (it is overwritten if it already exists)
        #[arg(long)]
        out_file: PathBuf,
        /// One of the algorithms (md5, sha256, sha3-512, scrypt)
        #[arg(long, default_value = "md5", value_parser = str::parse::<Algorithm>)]
        algorithm: Algorithm,
        /// Number of worker threads
        #[arg(long, default_value_t = 1, value_parser = parse_positive)]
        threads: usize,
    },
    /// Printing a hash file
    DumpHashes {
        /// A file produced by gen-hashes as input
        #[arg(long)]
        in_file: PathBuf,
    },
}

/// Parses an integer (that must be greater than zero)
fn parse_positive(s: &str) -> std::result::Result<usize, String> {
    let n: usize = s.parse().map_err(|e| format!("{e}"))?;
    if n == 0 {
        Err("must be greater than 0".to_owned())
    } else {
        Ok(n)
    }
}

/// Logs go to stderr so they never mix with output
fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .init();
}

fn main() -> Result<()> {
    init_tracing();
    match Cli::parse().command {
        Commands::GenPasswords {
            chars,
            num,
            threads,
            out_file,
        } => {
            let mut out: Box<dyn Write> = match &out_file {
                Some(path) => Box::new(BufWriter::new(
                    File::create(path).map_err(|e| anyhow!("creating {}: {e}", path.display()))?,
                )),
                None => Box::new(BufWriter::new(io::stdout().lock())),
            };
            generate_passwords(chars, num, threads, &mut out)
                .map_err(|e| anyhow!("generating passwords: {e}"))?;
        }
        Commands::GenHashes {
            in_file,
            out_file,
            algorithm,
            threads,
        } => {
            let input =
                File::open(&in_file).map_err(|e| anyhow!("opening {}: {e}", in_file.display()))?;
            let list = PasswordList::read(BufReader::new(input))
                .map_err(|e| anyhow!("reading passwords from {}: {e}", in_file.display()))?;
            let file = File::create(&out_file)
                .map_err(|e| anyhow!("creating {}: {e}", out_file.display()))?;
            let mut out = BufWriter::new(file);
            hash_passwords(&list, algorithm, threads, &mut out)
                .map_err(|e| anyhow!("writing hashes to {}: {e}", out_file.display()))?;
        }
        Commands::DumpHashes { in_file } => {
            let input =
                File::open(&in_file).map_err(|e| anyhow!("opening {}: {e}", in_file.display()))?;
            let mut out = BufWriter::new(io::stdout().lock());
            dump_hashes(BufReader::new(input), &mut out)
                .map_err(|e| anyhow!("dumping {}: {e}", in_file.display()))?;
        }
    }
    Ok(())
}
