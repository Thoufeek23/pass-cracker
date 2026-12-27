#![deny(clippy::unwrap_used, clippy::expect_used)]
//! The main code generate passwords hash them and dump hash files

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Write};
use std::path::PathBuf;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use pass_cracker_core::{
    crack, dump_hashes, dump_rainbow_table, generate_passwords, generate_rainbow_table,
    hash_passwords, Algorithm, HashFile, PasswordList, RainbowTable,
};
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
    /// Generate random printable ASCII passwords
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
    /// Build a rainbow table (one chain per seed password)
    GenRainbowTable {
        /// Seed passwords one per line (gen-passwords format)
        #[arg(long)]
        in_file: PathBuf,
        /// write the rainbow table
        #[arg(long)]
        out_file: PathBuf,
        /// Links per chain
        #[arg(long, default_value_t = 5, value_parser = parse_positive)]
        num_links: usize,
        /// One of md5, sha256, sha3-512
        #[arg(long, default_value = "md5", value_parser = str::parse::<Algorithm>)]
        algorithm: Algorithm,
        /// Number of worker threads
        #[arg(long, default_value_t = 1, value_parser = parse_positive)]
        threads: usize,
    },
    /// Print a rainbow table as text
    DumpRainbowTable {
        /// A file produced by gen-rainbow-table
        #[arg(long)]
        in_file: PathBuf,
    },
    /// Crack hashes against a rainbow table
    Crack {
        /// The rainbow table to crack against
        #[arg(long)]
        in_file: PathBuf,
        /// Hashes to crack (gen-hashes format)
        #[arg(long)]
        hashes: PathBuf,
        /// write results (stdout if not given)
        #[arg(long)]
        out_file: Option<PathBuf>,
        /// Number of worker threads
        #[arg(long, default_value_t = 1, value_parser = parse_positive)]
        threads: usize,
    },
    /// Run the pass-cracker network server
    Server {
        /// IP address to bind
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Port to bind
        #[arg(long, default_value_t = 2025, value_parser = clap::value_parser!(u16).range(1..))]
        port: u16,
        /// Total threads for cracking, across all clients
        #[arg(long, default_value_t = 1, value_parser = parse_positive)]
        compute_threads: usize,
        /// Threads for the async runtime
        #[arg(long, default_value_t = 1, value_parser = parse_positive)]
        async_threads: usize,
        /// Cache already-cracked hashes
        #[arg(long)]
        cache_size: Option<usize>,
    },
    /// Talk to a pass-cracker server
    Client {
        #[command(subcommand)]
        command: ClientCommands,
    },
}

/// The client subcommands
#[derive(Subcommand, Debug)]
enum ClientCommands {
    /// Upload a rainbow table to the server under a name
    Upload {
        /// Server address
        #[arg(long)]
        server: String,
        /// Rainbow table to upload
        #[arg(long)]
        in_file: PathBuf,
        /// Name to store the table under
        #[arg(long)]
        name: String,
    },
    /// Send a hashes file and print the server's crack results
    Crack {
        /// Server address
        #[arg(long)]
        server: String,
        /// Hashes to crack
        #[arg(long)]
        in_file: PathBuf,
        /// Results file
        #[arg(long)]
        out_file: Option<PathBuf>,
    },
}

/// Opens path for buffered reading
fn open_input(path: &PathBuf) -> Result<BufReader<File>> {
    let file = File::open(path).map_err(|e| anyhow!("opening {}: {e}", path.display()))?;
    Ok(BufReader::new(file))
}

/// Opens out_file for writing or stdout when it is None
fn open_output(out_file: Option<&PathBuf>) -> Result<Box<dyn Write>> {
    Ok(match out_file {
        Some(path) => Box::new(BufWriter::new(
            File::create(path).map_err(|e| anyhow!("creating {}: {e}", path.display()))?,
        )),
        None => Box::new(BufWriter::new(io::stdout().lock())),
    })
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
            let mut out = open_output(out_file.as_ref())?;
            generate_passwords(chars, num, threads, &mut out)
                .map_err(|e| anyhow!("generating passwords: {e}"))?;
        }
        Commands::GenHashes {
            in_file,
            out_file,
            algorithm,
            threads,
        } => {
            let list = PasswordList::read(open_input(&in_file)?)
                .map_err(|e| anyhow!("reading passwords from {}: {e}", in_file.display()))?;
            let file = File::create(&out_file)
                .map_err(|e| anyhow!("creating {}: {e}", out_file.display()))?;
            let mut out = BufWriter::new(file);
            hash_passwords(&list, algorithm, threads, &mut out)
                .map_err(|e| anyhow!("writing hashes to {}: {e}", out_file.display()))?;
        }
        Commands::DumpHashes { in_file } => {
            let mut out = BufWriter::new(io::stdout().lock());
            dump_hashes(open_input(&in_file)?, &mut out)
                .map_err(|e| anyhow!("dumping {}: {e}", in_file.display()))?;
        }
        Commands::GenRainbowTable {
            in_file,
            out_file,
            num_links,
            algorithm,
            threads,
        } => {
            let seeds = PasswordList::read(open_input(&in_file)?)
                .map_err(|e| anyhow!("reading seeds from {}: {e}", in_file.display()))?;
            // The table is built in memory, so a bad input never leaves a file behind
            let table = generate_rainbow_table(&seeds, algorithm, num_links as u128, threads)
                .map_err(|e| anyhow!("building a table from {}: {e}", in_file.display()))?;
            std::fs::write(&out_file, table)
                .map_err(|e| anyhow!("writing {}: {e}", out_file.display()))?;
        }
        Commands::DumpRainbowTable { in_file } => {
            let mut out = BufWriter::new(io::stdout().lock());
            dump_rainbow_table(open_input(&in_file)?, &mut out)
                .map_err(|e| anyhow!("dumping {}: {e}", in_file.display()))?;
        }
        Commands::Crack {
            in_file,
            hashes,
            out_file,
            threads,
        } => {
            let table = RainbowTable::read(open_input(&in_file)?)
                .map_err(|e| anyhow!("reading rainbow table {}: {e}", in_file.display()))?;
            let hash_file = HashFile::read(open_input(&hashes)?)
                .map_err(|e| anyhow!("reading hashes {}: {e}", hashes.display()))?;
            let results = crack(&table, &hash_file, threads)
                .map_err(|e| anyhow!("cracking {}: {e}", hashes.display()))?;
            if results.is_empty() {
                // Nothing cracked is not an error, but the spec wants a nonzero exit.
                // We have not opened the output file yet, so there is nothing to flush.
                eprintln!("No passwords found.");
                std::process::exit(1);
            }
            let mut out = open_output(out_file.as_ref())?;
            out.write_all(&results)?;
            out.flush()?;
        }
        Commands::Server {
            bind,
            port,
            compute_threads,
            async_threads,
            cache_size,
        } => {
            pass_cracker_server::run(pass_cracker_server::ServerConfig {
                bind,
                port,
                compute_threads,
                async_threads,
                cache_size,
            })
            .context("running the server")?;
        }
        Commands::Client { command } => run_client(command)?,
    }
    Ok(())
}

/// Runs a client subcommand
fn run_client(command: ClientCommands) -> Result<()> {
    let response = match &command {
        ClientCommands::Upload {
            server,
            in_file,
            name,
        } => pass_cracker_client::upload(server, in_file, name)
            .with_context(|| format!("uploading {} to {server}", in_file.display()))?,
        ClientCommands::Crack {
            server, in_file, ..
        } => pass_cracker_client::crack(server, in_file)
            .with_context(|| format!("cracking {} against {server}", in_file.display()))?,
    };

    if response.status == pass_cracker_core::wire::STATUS_OK {
        match &command {
            ClientCommands::Crack { out_file, .. } => {
                let mut out = open_output(out_file.as_ref())?;
                out.write_all(&response.payload)?;
                out.flush()?;
            }
            ClientCommands::Upload { .. } => {
                let mut out = io::stdout().lock();
                out.write_all(&response.payload)?;
                out.flush()?;
            }
        }
        Ok(())
    } else {
        eprintln!("{}", String::from_utf8_lossy(&response.payload));
        std::process::exit(1);
    }
}
