//! The binary rainbow table format
//!
//! Header: MAGIC (12 bytes "rainbowtable"), VERSION (1), ALGORITHM_LEN (1), ALGORITHM (ALGORITHM_LEN bytes), PASSWORD_LEN (1), CHARSET_SIZE (16, big-endian u128), NUM_LINKS (16, big-endian u128), ASCII_OFFSET (1), REDUCTION (1)
//!
//! After the header, chains back to back come and each one the L-byte start password then the L-byte end password

use std::io::{ErrorKind, Read, Write};

use crate::algorithm::Algorithm;
use crate::error::{PassCrackerError, Result};
use crate::reduction::{ASCII_OFFSET, CHARSET_SIZE, REDUCTION_ID};

/// The 12 bytes every rainbow table starts with
pub const MAGIC: &[u8; 12] = b"rainbowtable";
/// The only rainbow table version allowed
pub const TABLE_VERSION: u8 = 1;

/// The parsed header of a rainbow table
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RainbowHeader {
    /// Hash algorithm the chains were built with
    pub algorithm: Algorithm,
    /// Password length L (0 only for a table with no chains)
    pub password_len: u8,
    /// Links per chain
    pub num_links: u128,
}

impl RainbowHeader {
    /// Writes the header (charset, offset and reduction are always 95, 32 and 0)
    ///
    /// # Errors
    ///
    /// PassCrackerError::Io if the writer fails
    pub fn write<W: Write>(&self, out: &mut W) -> Result<()> {
        let name = self.algorithm.name().as_bytes();
        // Algorithm names are at most 8 bytes so the length always fits in a u8
        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.push(TABLE_VERSION);
        bytes.push(name.len() as u8);
        bytes.extend_from_slice(name);
        bytes.push(self.password_len);
        bytes.extend_from_slice(&CHARSET_SIZE.to_be_bytes());
        bytes.extend_from_slice(&self.num_links.to_be_bytes());
        bytes.push(ASCII_OFFSET);
        bytes.push(REDUCTION_ID);
        out.write_all(&bytes)?;
        Ok(())
    }

    /// Reads a header and leaves the reader at the start of the chains
    ///
    /// Anything we can not crack against is refused here with an error (bad value)
    ///
    /// # Errors
    ///
    /// PassCrackerError::InvalidTableHeader, UnsupportedReduction, UnknownAlgorithm, InvalidParameter (scrypt) or Io
    pub fn read<R: Read>(input: &mut R) -> Result<Self> {
        let mut magic = [0u8; 12];
        read_bytes(input, &mut magic)?;
        if &magic != MAGIC {
            return Err(bad_header("file does not start with `rainbowtable`"));
        }

        let version = read_u8(input)?;
        if version != TABLE_VERSION {
            return Err(bad_header(format!(
                "version {version} is not supported (only version 1)"
            )));
        }

        let mut name = vec![0u8; usize::from(read_u8(input)?)];
        read_bytes(input, &mut name)?;
        let name =
            String::from_utf8(name).map_err(|_| bad_header("algorithm name is not valid UTF-8"))?;
        let algorithm: Algorithm = name.parse()?;
        algorithm.check_table_support()?;

        let password_len = read_u8(input)?;
        let charset_size = read_u128(input)?;
        let num_links = read_u128(input)?;
        let ascii_offset = read_u8(input)?;
        let reduction = read_u8(input)?;

        if reduction != REDUCTION_ID {
            return Err(PassCrackerError::UnsupportedReduction(reduction));
        }
        if charset_size != CHARSET_SIZE || ascii_offset != ASCII_OFFSET {
            return Err(bad_header(format!(
                "charset size {charset_size} with ASCII offset {ascii_offset} is not supported (only 95 and 32)"
            )));
        }
        if num_links == 0 {
            return Err(bad_header("NUM_LINKS is 0"));
        }
        Ok(Self {
            algorithm,
            password_len,
            num_links,
        })
    }
}

/// Short for an InvalidTableHeader error
fn bad_header(reason: impl Into<String>) -> PassCrackerError {
    PassCrackerError::InvalidTableHeader(reason.into())
}

/// Fills buf, turning a short file into InvalidTableHeader
fn read_bytes<R: Read>(input: &mut R, buf: &mut [u8]) -> Result<()> {
    input.read_exact(buf).map_err(|e| {
        if e.kind() == ErrorKind::UnexpectedEof {
            bad_header("file ends inside the header")
        } else {
            e.into()
        }
    })
}

/// Reads one byte of the header
fn read_u8<R: Read>(input: &mut R) -> Result<u8> {
    let mut buf = [0u8; 1];
    read_bytes(input, &mut buf)?;
    Ok(buf[0])
}

/// Reads a big-endian u128 from the header
fn read_u128<R: Read>(input: &mut R) -> Result<u128> {
    let mut buf = [0u8; 16];
    read_bytes(input, &mut buf)?;
    Ok(u128::from_be_bytes(buf))
}

/// A whole rainbow table held in memory
#[derive(Clone, Debug)]
pub struct RainbowTable {
    /// The table's header
    pub header: RainbowHeader,
    /// Every chain as (start, end) in file order
    pub chains: Vec<(Vec<u8>, Vec<u8>)>,
}

impl RainbowTable {
    /// Reads a whole table (header and every chain)
    ///
    /// # Errors
    ///
    /// Anything from RainbowHeader::read, PassCrackerError::TruncatedData if the data does not split into whole chains or UnsupportedPasswordLength if L is 0 but there are chains
    pub fn read<R: Read>(mut input: R) -> Result<Self> {
        let header = RainbowHeader::read(&mut input)?;
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;

        let len = usize::from(header.password_len);
        let mut chains = Vec::new();
        if len == 0 {
            // Only an empty table (no seeds) has L = 0
            if !data.is_empty() {
                return Err(PassCrackerError::UnsupportedPasswordLength(0));
            }
        } else {
            if data.len() % (2 * len) != 0 {
                return Err(PassCrackerError::TruncatedData {
                    trailing: data.len() % (2 * len),
                    width: 2 * len,
                });
            }
            for chain in data.chunks(2 * len) {
                let (start, end) = chain.split_at(len);
                chains.push((start.to_vec(), end.to_vec()));
            }
        }
        Ok(Self { header, chains })
    }
}
