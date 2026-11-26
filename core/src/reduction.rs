//! The reduction function that turns a hash to a password
//!
//! Formula: R(h, k) = index_to_password(((h_int mod N^L) + k) mod N^L); h_int is the first 16 bytes of the digest as a big-endian u128, k is the link number and N^L is the key space

use num::BigUint;

use crate::error::{PassCrackerError, Result};

/// The radix N (95 printable ASCII characters)
pub const CHARSET_SIZE: u128 = 95;
/// Byte value of the first character
pub const ASCII_OFFSET: u8 = 32;
/// The REDUCTION header byte for the reduction function
pub const REDUCTION_ID: u8 = 0;
/// Longest password whose key space still fits in a u128 (95^19 fits and 95^20 breaks)
const MAX_U128_LEN: u8 = 19;

/// The key space N^L as a u128 when it fits and as a BigUint when it does not
#[derive(Clone, Debug)]
enum KeySpace {
    Small(u128),
    Big(BigUint),
}

/// The reduction function for one password length
#[derive(Clone, Debug)]
pub struct Reducer {
    password_len: u8,
    key_space: KeySpace,
}

impl Reducer {
    /// Builds the reduction function for passwords of password_len characters
    ///
    /// # Errors
    ///
    /// PassCrackerError::UnsupportedPasswordLength if password_len is 0
    pub fn new(password_len: u8) -> Result<Self> {
        if password_len == 0 {
            return Err(PassCrackerError::UnsupportedPasswordLength(0));
        }
        let power = u32::from(password_len);
        let key_space = if password_len <= MAX_U128_LEN {
            KeySpace::Small(CHARSET_SIZE.pow(power))
        } else {
            KeySpace::Big(BigUint::from(CHARSET_SIZE).pow(power))
        };
        Ok(Self {
            password_len,
            key_space,
        })
    }

    /// Password length
    pub fn password_len(&self) -> u8 {
        self.password_len
    }

    /// Computes R(digest, link) and writes the password into out (out must be L bytes)
    ///
    /// # Errors
    ///
    /// PassCrackerError::InvalidParameter if digest has fewer than 16 bytes
    pub fn reduce(&self, digest: &[u8], link: u128, out: &mut [u8]) -> Result<()> {
        // first 16 bytes of the digest as a big-endian u128
        let mut first = [0u8; 16];
        first.copy_from_slice(digest.get(..16).ok_or(PassCrackerError::InvalidParameter {
            name: "digest",
            reason: "must be at least 16 bytes",
        })?);
        let h_int = u128::from_be_bytes(first);

        // reduce and add the link number
        match &self.key_space {
            KeySpace::Small(space) => {
                // Both parts are below 95^19 so adding them can not overflow a u128
                let index = (h_int % space + link % space) % space;
                write_index(index, out);
            }
            KeySpace::Big(space) => {
                let index = (BigUint::from(h_int) % space + BigUint::from(link)) % space;
                write_big_index(&index, out);
            }
        }
        Ok(())
    }
}

/// index as base-95 digits, most significant first, plus the ASCII offset
fn write_index(mut index: u128, out: &mut [u8]) {
    for byte in out.iter_mut().rev() {
        // index % 95 is below 95 so it always fits in a u8
        *byte = ASCII_OFFSET + (index % CHARSET_SIZE) as u8;
        index /= CHARSET_SIZE;
    }
}

/// BigUint index (L of 20 or more)
fn write_big_index(index: &BigUint, out: &mut [u8]) {
    // to_radix_be gives the base-95 digits most significant first without the leading zeros
    let digits = index.to_radix_be(95);
    out.fill(ASCII_OFFSET);
    for (byte, digit) in out.iter_mut().rev().zip(digits.iter().rev()) {
        *byte = ASCII_OFFSET + digit;
    }
}

/// Turns an index into its password_len-character password
///
/// index should be below N^L otherwise only its lowest password_len digits are used
///
/// # Examples
///
/// The reference values from the spec for password length 4
///
/// ```
/// use pass_cracker_core::index_to_password;
/// assert_eq!(index_to_password(0, 4), b"    ");
/// assert_eq!(index_to_password(1, 4), b"   !");
/// assert_eq!(index_to_password(95u128.pow(4) - 1, 4), b"~~~~");
/// ```
pub fn index_to_password(index: u128, password_len: u8) -> Vec<u8> {
    let mut password = vec![0u8; usize::from(password_len)];
    write_index(index, &mut password);
    password
}
