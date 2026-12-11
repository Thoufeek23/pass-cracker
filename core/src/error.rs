//! This file holds the error types returned if a function fails in this crate

use thiserror::Error;

/// Errors that can be produced by pass-cracker-core
#[derive(Debug, Error)]
pub enum PassCrackerError {
    /// Error for reading or writing a file or stream failed
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Error for numeric option that was out of range
    #[error("invalid {name}: {reason}")]
    InvalidParameter {
        /// Rejected option
        name: &'static str,
        /// Reson for rejection
        reason: &'static str,
    },

    /// Error for password length mismatch (current passwords length is not equal to the first passwords length)
    #[error("password on line {line} has {got} bytes, but the first password has {expected}")]
    PasswordLengthMismatch {
        /// Line number of the mismatched password
        line: usize,
        /// Length of the first password
        expected: usize,
        /// Length of this password
        got: usize,
    },

    /// Error for the first password does not fit in the one-byte PASSWORD_LEN field (Too long password)
    #[error("first password is {len} bytes long; the hash file format allows at most 255")]
    PasswordTooLong {
        /// Length in bytes of the first password
        len: usize,
    },

    /// Error for the chosen algorithm that is not in our scope
    #[error("unknown algorithm `{0}` (expected md5, sha256, sha3-512 or scrypt)")]
    UnknownAlgorithm(String),

    /// Error for the hash file header that is malformed
    #[error("invalid hash file header: {0}")]
    InvalidHeader(&'static str),

    /// Error if the data section ends in the middle of a hash
    #[error("data section ends partway through an entry ({trailing} of {width} bytes)")]
    TruncatedData {
        /// Number of stray bytes at the end of the file
        trailing: usize,
        /// Width of one hash for the file's algorithm
        width: usize,
    },

    /// Error if the scrypt parameters were rejected by the scrypt crate
    #[error("invalid scrypt parameters")]
    ScryptParams(#[from] scrypt::errors::InvalidParams),

    /// Error if the scrypt output length was rejected by the scrypt crate
    #[error("invalid scrypt output length")]
    ScryptOutput(#[from] scrypt::errors::InvalidOutputLen),

    /// Error if a worker thread panicked
    #[error("a worker thread panicked")]
    WorkerPanicked,

    /// Error for a password length the rainbow table code cannot handle
    #[error("password length {0} is not supported (supported lengths are 1 to 255)")]
    UnsupportedPasswordLength(usize),

    /// Error for a seed that has a byte outside printable ASCII (32 to 126)
    #[error("seed on line {line} has byte {byte}, which is not printable ASCII (32 to 126)")]
    InvalidSeedCharacter {
        /// Line number of the bad seed
        line: usize,
        /// The byte that is out of range
        byte: u8,
    },

    /// Error for a rainbow table header that is malformed or that this crate can not read (bad magic, version, algorithm or charset)
    #[error("invalid rainbow table header: {0}")]
    InvalidTableHeader(String),

    /// Error for a rainbow table built with a some other reduction function
    #[error("unsupported reduction function {0} (only reduction 0 is supported)")]
    UnsupportedReduction(u8),

    /// Error for a malformed wire-protocol frame (bad magic, version, length, or encoding)
    #[error("protocol error: {0}")]
    Protocol(String),

    /// Error for a hashes file that does not match the table it is cracked against
    #[error("hashes file is {hashes_algorithm} with password length {hashes_len}, but the table is {table_algorithm} with password length {table_len}")]
    TableMismatch {
        /// Algorithm of the rainbow table
        table_algorithm: &'static str,
        /// Password length of the rainbow table
        table_len: u8,
        /// Algorithm of the hashes file
        hashes_algorithm: &'static str,
        /// Password length of the hashes file
        hashes_len: u8,
    },
}

/// Shorthand for Result<T, PassCrackerError>
pub type Result<T> = std::result::Result<T, PassCrackerError>;
