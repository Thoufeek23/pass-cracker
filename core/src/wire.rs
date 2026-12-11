//! The wire protocol constants and frame builders shared by the server and the client
//!
//! Everything on the wire is length-prefixed binary and all multi-byte integers are big-endian. This only builds frames, the reading and writing is in the server and client crates. Having the format in one place means both sides always agree on it

use crate::error::{PassCrackerError, Result};

/// MAGIC for an upload request (6 bytes)
pub const UPLOAD_MAGIC: &[u8] = b"upload";
/// MAGIC for a crack request (5 bytes)
pub const CRACK_MAGIC: &[u8] = b"crack";
/// The only protocol version
pub const PROTOCOL_VERSION: u8 = 1;
/// STATUS byte for a successful response
pub const STATUS_OK: u8 = 0;
/// STATUS byte for an error response
pub const STATUS_ERR: u8 = 1;

/// A short protocol error
pub(crate) fn protocol(reason: impl Into<String>) -> PassCrackerError {
    PassCrackerError::Protocol(reason.into())
}

/// Builds the bytes of an upload request frame
///
/// Layout: `upload` (6), VERSION (1), NAME_LEN (1), NAME (NAME_LEN, UTF-8), PAYLOAD_SIZE (8, u64 big-endian), PAYLOAD
///
/// # Errors
///
/// PassCrackerError::Protocol if name is longer than 255 bytes (NAME_LEN is a single byte)
///
/// # Examples
///
/// ```
/// use pass_cracker_core::wire::build_upload_request;
/// let frame = build_upload_request("demo", b"abc")?;
/// let mut expected = b"upload".to_vec();
/// expected.extend_from_slice(&[1, 4]);
/// expected.extend_from_slice(b"demo");
/// expected.extend_from_slice(&3u64.to_be_bytes());
/// expected.extend_from_slice(b"abc");
/// assert_eq!(frame, expected);
/// assert!(build_upload_request(&"x".repeat(256), b"abc").is_err());
/// # Ok::<(), pass_cracker_core::PassCrackerError>(())
/// ```
pub fn build_upload_request(name: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let name_bytes = name.as_bytes();
    let name_len = u8::try_from(name_bytes.len())
        .map_err(|_| protocol("table name is longer than 255 bytes"))?;
    let mut buf = Vec::with_capacity(UPLOAD_MAGIC.len() + 2 + name_bytes.len() + 8 + payload.len());
    buf.extend_from_slice(UPLOAD_MAGIC);
    buf.push(PROTOCOL_VERSION);
    buf.push(name_len);
    buf.extend_from_slice(name_bytes);
    buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    buf.extend_from_slice(payload);
    Ok(buf)
}

/// Builds the bytes of a crack request frame
///
/// Layout: `crack` (5), VERSION (1), PAYLOAD_SIZE (8, u64 big-endian), PAYLOAD
///
/// # Examples
///
/// ```
/// use pass_cracker_core::wire::build_crack_request;
/// let frame = build_crack_request(&[0xaa; 300]);
/// assert_eq!(&frame[..6], b"crack\x01");
/// assert_eq!(&frame[6..14], &[0, 0, 0, 0, 0, 0, 0x01, 0x2c]);
/// assert_eq!(frame.len(), 14 + 300);
/// ```
pub fn build_crack_request(payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(CRACK_MAGIC.len() + 1 + 8 + payload.len());
    buf.extend_from_slice(CRACK_MAGIC);
    buf.push(PROTOCOL_VERSION);
    buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Builds the bytes of a response frame (both request kinds share it)
///
/// Layout: STATUS (1), PAYLOAD_SIZE (8, u64 big-endian), PAYLOAD
///
/// # Examples
///
/// ```
/// use pass_cracker_core::wire::{build_response, STATUS_OK};
/// // 22 bytes: STATUS, PAYLOAD_SIZE, then the message
/// let frame = build_response(STATUS_OK, b"uploaded demo");
/// assert_eq!(&frame[..9], &[0, 0, 0, 0, 0, 0, 0, 0, 13]);
/// assert_eq!(&frame[9..], b"uploaded demo");
/// ```
pub fn build_response(status: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 8 + payload.len());
    buf.push(status);
    buf.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}
