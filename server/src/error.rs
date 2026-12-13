//! Error types for the server
//!
//! A bad request (bad frame, a payload that does not parse, a payload too large) becomes a STATUS 1 response and the server keeps going. Only a startup failure or an I/O error on a socket that is already gone ends without a reply

use thiserror::Error;

/// Anything that can go wrong while running the server or serving a connection
#[derive(Debug, Error)]
pub enum ServerError {
    /// A socket or runtime I/O error (usually no one is left to tell so the connection just closes)
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A bad frame (bad magic or version, a non-UTF-8 name or a frame that ends early), answered with STATUS 1
    #[error("{0}")]
    Protocol(String),

    /// A PAYLOAD_SIZE bigger than the server will allocate, answered with STATUS 1
    #[error("payload size {size} exceeds the server limit of {max} bytes")]
    PayloadTooLarge {
        /// The size the client asked for
        size: u64,
        /// The largest the server will accept
        max: u64,
    },

    /// A payload (table or hashes file) that does not parse, answered with STATUS 1
    #[error("{0}")]
    Core(#[from] pass_cracker_core::PassCrackerError),

    /// A cracking job failed, answered with STATUS 1
    #[error("cracking failed: {0}")]
    Compute(String),

    /// A startup failure (building the runtime or the cache) that stops the server
    #[error("server startup failed: {0}")]
    Startup(String),
}

impl ServerError {
    /// The message to send back as a STATUS 1 payload or None when there is no one to send it to
    pub(crate) fn client_message(&self) -> Option<String> {
        match self {
            // A dead socket can not be told anything so the caller just logs it
            ServerError::Io(_) => None,
            // A startup error never reaches a connection but just in case
            ServerError::Startup(_) => None,
            other => Some(other.to_string()),
        }
    }
}
