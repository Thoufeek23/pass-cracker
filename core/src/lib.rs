#![deny(clippy::unwrap_used, clippy::expect_used)]
#![warn(missing_docs)]
//! pass-cracker core logic to generate passwords, hash them, and build, dump and crack against rainbow tables
//!
//! The cli crate only parses arguments and calls into this crate
//!
//! # Hash file format
//!
//! VERSION (1 byte) | ALGORITHM_LEN (1) | ALGORITHM (ASCII) | PASSWORD_LEN (1) is followed immediately by fixed-width hashes back to back (in no order)
//!
//! # Rainbow table format
//!
//! See the rainbow_table module: a 49 + ALGORITHM_LEN byte header, then one start/end password pair per chain

mod algorithm;
mod crack;
mod dump_table;
mod error;
mod gen_table;
mod hashfile;
mod hashing;
mod passwords;
mod rainbow_table;
mod reduction;
mod thread_helpers;
pub mod wire;

pub use algorithm::Algorithm;
pub use crack::{crack, TableSearcher};
pub use dump_table::dump_rainbow_table;
pub use error::{PassCrackerError, Result};
pub use gen_table::generate_rainbow_table;
pub use hashfile::{dump_hashes, HashFile, Header, VERSION};
pub use hashing::{hash_passwords, PasswordList};
pub use passwords::generate_passwords;
pub use rainbow_table::{RainbowHeader, RainbowTable};
pub use reduction::index_to_password;
