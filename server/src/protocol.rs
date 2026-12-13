//! Reading a request frame from a client
//!
//! TCP has no message boundaries so every field is read with an exact length, first the header fields and then exactly PAYLOAD_SIZE payload bytes. All multi-byte integers are big-endian

use std::io::ErrorKind;

use pass_cracker_core::wire::{CRACK_MAGIC, PROTOCOL_VERSION, UPLOAD_MAGIC};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::ServerError;

/// The biggest payload the server accepts so a huge PAYLOAD_SIZE can not make it allocate without limit
pub const MAX_PAYLOAD: u64 = 1 << 30;

/// A parsed request
pub enum Request {
    /// Upload a rainbow table under a name
    Upload {
        /// The name the client gave the table
        name: String,
        /// The table bytes
        payload: Vec<u8>,
    },
    /// Crack a hashes file against all stored tables
    Crack {
        /// The hashes-file bytes
        payload: Vec<u8>,
    },
}

/// Reads one request frame
///
/// # Errors
///
/// ServerError::Protocol for a bad magic, version, non-UTF-8 name or a frame that ends early, ServerError::PayloadTooLarge for an oversized payload, or ServerError::Io if the connection fails
pub async fn read_request<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Request, ServerError> {
    match read_frame(stream).await {
        // The client stopped partway but we can still write so this gets a STATUS 1 reply
        Err(ServerError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => Err(
            ServerError::Protocol("request ended before the frame was complete".to_owned()),
        ),
        other => other,
    }
}

/// Reads the fields of one frame in order
async fn read_frame<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Request, ServerError> {
    // The two magics are 5 and 6 bytes but already differ in the first 5 so read 5 first
    let mut magic = [0u8; 5];
    stream.read_exact(&mut magic).await?;

    if magic == CRACK_MAGIC {
        read_version(stream).await?;
        let payload = read_payload(stream).await?;
        Ok(Request::Crack { payload })
    } else if magic == UPLOAD_MAGIC[..5] {
        let last = read_u8(stream).await?;
        if last != UPLOAD_MAGIC[5] {
            return Err(ServerError::Protocol("unknown request magic".to_owned()));
        }
        read_version(stream).await?;
        let name_len = read_u8(stream).await?;
        let mut name_bytes = vec![0u8; usize::from(name_len)];
        stream.read_exact(&mut name_bytes).await?;
        let name = String::from_utf8(name_bytes)
            .map_err(|_| ServerError::Protocol("NAME is not valid UTF-8".to_owned()))?;
        let payload = read_payload(stream).await?;
        Ok(Request::Upload { name, payload })
    } else {
        Err(ServerError::Protocol("unknown request magic".to_owned()))
    }
}

/// Reads and checks the VERSION byte
async fn read_version<R: AsyncRead + Unpin>(stream: &mut R) -> Result<(), ServerError> {
    let version = read_u8(stream).await?;
    if version != PROTOCOL_VERSION {
        return Err(ServerError::Protocol(format!(
            "unsupported version {version} (only version {PROTOCOL_VERSION})"
        )));
    }
    Ok(())
}

/// Reads one byte
async fn read_u8<R: AsyncRead + Unpin>(stream: &mut R) -> Result<u8, ServerError> {
    let mut byte = [0u8; 1];
    stream.read_exact(&mut byte).await?;
    Ok(byte[0])
}

/// Reads the 8-byte big-endian PAYLOAD_SIZE and then exactly that many payload bytes
async fn read_payload<R: AsyncRead + Unpin>(stream: &mut R) -> Result<Vec<u8>, ServerError> {
    let mut size_bytes = [0u8; 8];
    stream.read_exact(&mut size_bytes).await?;
    let size = u64::from_be_bytes(size_bytes);
    if size > MAX_PAYLOAD {
        return Err(ServerError::PayloadTooLarge {
            size,
            max: MAX_PAYLOAD,
        });
    }
    // Not allocating size bytes up front because a client could claim 1 GiB and send nothing,
    // so the Vec only grows as bytes arrive and it loops because read can return less than asked
    let size = size as usize;
    let mut payload = Vec::new();
    let mut buf = [0u8; 8192];
    while payload.len() < size {
        let want = (size - payload.len()).min(buf.len());
        let n = stream.read(&mut buf[..want]).await?;
        if n == 0 {
            // The client stopped before the whole payload arrived
            return Err(ServerError::Protocol(format!(
                "PAYLOAD_SIZE is {size} but only {} bytes arrived",
                payload.len()
            )));
        }
        payload.extend_from_slice(&buf[..n]);
    }
    Ok(payload)
}
