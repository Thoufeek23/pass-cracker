//! Error type for the client

use thiserror::Error;

/// Things that can go wrong sending a request or reading a response
#[derive(Debug, Error)]
pub enum ClientError {
    /// Reading the input file, connecting or talking to the server failed
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Building the request frame failed
    #[error(transparent)]
    Core(#[from] pass_cracker_core::PassCrackerError),

    /// The server giving a response payload too large
    #[error("server response of {0} bytes is too large")]
    ResponseTooLarge(u64),
}
