#![deny(clippy::unwrap_used, clippy::expect_used)]
#![warn(missing_docs)]
//! pass-cracker core logic to generate passwords, hashing, reading and writing the binary hash file format
//!
//! The cli crate only parses arguments and calls into this crate
//!
//! # Hash file format
//!
//! VERSION (1 byte) | ALGORITHM_LEN (1) | ALGORITHM (ASCII) | PASSWORD_LEN (1) is followed immediately by fixed-width hashes back to back (in no order)

mod algorithm;
mod error;
mod hashfile;
mod hashing;
mod passwords;
mod thread_helpers;

pub use algorithm::Algorithm;
pub use error::{PassCrackerError, Result};
pub use hashfile::{dump_hashes, Header, VERSION};
pub use hashing::{hash_passwords, PasswordList};
pub use passwords::generate_passwords;
