#![deny(clippy::unwrap_used, clippy::expect_used)]
#![warn(missing_docs)]
//! The pass-cracker network client
//!
//! One request per connection (connect, write one request frame, read one response frame and the server closes it)

mod error;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use pass_cracker_core::wire::{build_crack_request, build_upload_request};

pub use error::ClientError;

/// The biggest response the client accepts
const MAX_RESPONSE: u64 = 1 << 30;

/// A response frame from the server
pub struct Response {
    /// STATUS byte (0 = success and 1 =error)
    pub status: u8,
    /// The response payload
    pub payload: Vec<u8>,
}

/// Uploads a rainbow table file
///
/// # Errors
///
/// ClientError::Io if the file can not be read or the server can not be reached or ClientError::Core if the name is too long
pub fn upload(server: &str, in_file: &Path, name: &str) -> Result<Response, ClientError> {
    let payload = std::fs::read(in_file)?;
    let request = build_upload_request(name, &payload)?;
    send(server, &request)
}

/// Sends a hashes file to be cracked against all of the server's tables
///
/// # Errors
///
/// ClientError::Io if the file can not be read or the server can not be reached
pub fn crack(server: &str, in_file: &Path) -> Result<Response, ClientError> {
    let payload = std::fs::read(in_file)?;
    let request = build_crack_request(&payload);
    send(server, &request)
}

/// Connects, writes the whole request and reads the response frame
fn send(server: &str, request: &[u8]) -> Result<Response, ClientError> {
    let mut stream = TcpStream::connect(server)?;
    stream.write_all(request)?;
    stream.flush()?;

    let mut status = [0u8; 1];
    stream.read_exact(&mut status)?;

    let mut size_bytes = [0u8; 8];
    stream.read_exact(&mut size_bytes)?;
    let size = u64::from_be_bytes(size_bytes);
    if size > MAX_RESPONSE {
        return Err(ClientError::ResponseTooLarge(size));
    }

    let mut payload = vec![0u8; size as usize];
    stream.read_exact(&mut payload)?;

    Ok(Response {
        status: status[0],
        payload,
    })
}
