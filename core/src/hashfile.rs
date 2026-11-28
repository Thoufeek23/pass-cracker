//! The binary hash file header and the dump hashes text output

use std::io::{ErrorKind, Read, Write};

use crate::algorithm::Algorithm;
use crate::error::{PassCrackerError, Result};

/// The only file format version this crate reads or writes
pub const VERSION: u8 = 1;

/// Lowercase hex digits
const HEX: &[u8; 16] = b"0123456789abcdef";

/// The parsed header of a hash file
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Algorithm the hashes were made with
    pub algorithm: Algorithm,
    /// Length of the passwords the hashes came from (0 for an empty file)
    pub password_len: u8,
}

impl Header {
    /// Writing the header (version, name length, name, password length)
    ///
    ///
    /// # Errors
    ///
    /// Returns PassCrackerError::Io if the writer fails
    pub fn write<W: Write>(&self, out: &mut W) -> Result<()> {
        let name = self.algorithm.name().as_bytes();
        let name_len = u8::try_from(name.len()).map_err(|_| {
            PassCrackerError::InvalidHeader("algorithm name is longer than 255 bytes")
        })?;

        let mut bytes = Vec::with_capacity(name.len() + 3);
        bytes.extend_from_slice(&[VERSION, name_len]);
        bytes.extend_from_slice(name);
        bytes.push(self.password_len);
        out.write_all(&bytes)?;
        Ok(())
    }

    /// Parses a header leaving the reader at the start of the data section
    ///
    /// # Errors
    ///
    /// Returns PassCrackerError::InvalidHeader if the file is short, has an unsupported version or a non-UTF-8 name, PassCrackerError::UnknownAlgorithm for an unrecognised name, or PassCrackerError::Io for other read failures
    pub fn read<R: Read>(input: &mut R) -> Result<Self> {
        let mut fixed = [0u8; 2];
        read_header_bytes(input, &mut fixed)?;
        let [version, name_len] = fixed;
        if version != VERSION {
            return Err(PassCrackerError::InvalidHeader("unsupported version"));
        }

        // The name length is one byte, so a 255 byte stack buffer always fits
        let mut name_buf = [0u8; 255];
        let name =
            name_buf
                .get_mut(..usize::from(name_len))
                .ok_or(PassCrackerError::InvalidHeader(
                    "algorithm name is longer than 255 bytes",
                ))?;
        read_header_bytes(input, name)?;
        let algorithm: Algorithm = std::str::from_utf8(name)
            .map_err(|_| PassCrackerError::InvalidHeader("algorithm name is not valid UTF-8"))?
            .parse()?;

        let mut password_len = [0u8; 1];
        read_header_bytes(input, &mut password_len)?;
        Ok(Self {
            algorithm,
            password_len: password_len[0],
        })
    }
}

/// A whole hash file held in memory (used by crack)
#[derive(Clone, Debug)]
pub struct HashFile {
    /// The file's header
    pub header: Header,
    /// The hashes in file order
    pub hashes: Vec<Vec<u8>>,
}

impl HashFile {
    /// Reads a whole hash file
    ///
    /// # Errors
    ///
    /// Anything from Header::read, PassCrackerError::TruncatedData if the data ends mid-hash, or PassCrackerError::Io
    pub fn read<R: Read>(mut input: R) -> Result<Self> {
        let header = Header::read(&mut input)?;
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        let width = header.algorithm.width();
        if data.len() % width != 0 {
            return Err(PassCrackerError::TruncatedData {
                trailing: data.len() % width,
                width,
            });
        }
        let hashes = data.chunks(width).map(|hash| hash.to_vec()).collect();
        Ok(Self { header, hashes })
    }
}

/// Fills buf from the header turning a short file into InvalidHeader
fn read_header_bytes<R: Read>(input: &mut R, buf: &mut [u8]) -> Result<()> {
    input.read_exact(buf).map_err(|e| {
        if e.kind() == ErrorKind::UnexpectedEof {
            PassCrackerError::InvalidHeader("file ends inside the header")
        } else {
            e.into()
        }
    })
}

/// Reading the next fixed-width record and Ok(false) means a clean end of file
///
/// error for a cut-off hash needs that count so this loops on read
fn read_record<R: Read>(input: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match input.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    match filled {
        0 => Ok(false),
        n if n == buf.len() => Ok(true),
        n => Err(PassCrackerError::TruncatedData {
            trailing: n,
            width: buf.len(),
        }),
    }
}

/// Writes hash as lowercase hex plus a newline with one write_all, reusing line as scratch space so no allocation happens per hash
fn write_hex_line<W: Write>(out: &mut W, hash: &[u8], line: &mut Vec<u8>) -> Result<()> {
    line.clear();
    for &byte in hash {
        line.push(HEX[usize::from(byte >> 4)]);
        line.push(HEX[usize::from(byte & 0x0f)]);
    }
    line.push(b'\n');
    out.write_all(line)?;
    Ok(())
}

/// Prints a hash file as text (three header lines, then one lowercase hex hash per line in file order)
///
/// # Errors
///
/// Any error from Header::read, PassCrackerError::TruncatedData if thedata section ends mid-hash, or PassCrackerError::Io
///
/// # Examples
///
/// ```
/// use pass_cracker_core::dump_hashes;
/// let file = [
///     1u8, 3, b'm', b'd', b'5', 4, 0xe2, 0xfc, 0x71, 0x4c, 0x47, 0x27, 0xee, 0x93,
///     0x95, 0xf3, 0x24, 0xcd, 0x2e, 0x7f, 0x33, 0x1f,
/// ];
/// let mut out = Vec::new();
/// dump_hashes(file.as_slice(), &mut out)?;
/// assert_eq!(
///     String::from_utf8(out)?,
///     "VERSION: 1\nALGORITHM: md5\nPASSWORD LENGTH: 4\ne2fc714c4727ee9395f324cd2e7f331f\n"
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn dump_hashes<R: Read, W: Write>(mut input: R, out: &mut W) -> Result<()> {
    let header = Header::read(&mut input)?;
    writeln!(out, "VERSION: {VERSION}")?;
    writeln!(out, "ALGORITHM: {}", header.algorithm.name())?;
    writeln!(out, "PASSWORD LENGTH: {}", header.password_len)?;

    let width = header.algorithm.width();
    let mut hash = vec![0u8; width];
    let mut line = Vec::with_capacity(width * 2 + 1);
    let mut count = 0usize;
    while read_record(&mut input, &mut hash)? {
        write_hex_line(out, &hash, &mut line)?;
        count += 1;
    }
    out.flush()?;
    tracing::debug!(count, "dumped hashes");
    Ok(())
}
