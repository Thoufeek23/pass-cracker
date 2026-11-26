//! Hash algorithms and the code that runs them

use std::str::FromStr;

use sha2::Digest;

use crate::error::{PassCrackerError, Result};

/// scrypt cost parameters (Taken from the project desing note for scrypt)
const SCRYPT_LOG_N: u8 = 14;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;
const SCRYPT_LEN: usize = 64;
/// Made the salt deliberately weak by fixing all-zero so that it keeps hashes fixed width
const SCRYPT_SALT: [u8; 16] = [0u8; 16];

/// All hashing algorithms supported
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// MD5 (16-byte)
    Md5,
    /// SHA-256 (32-byte)
    Sha256,
    /// SHA3-512 (64-byte)
    Sha3512,
    /// scrypt (64-byte keys)
    Scrypt,
}

impl Algorithm {
    /// The lowercase ASCII name stored in the hash file header
    pub fn name(self) -> &'static str {
        match self {
            Self::Md5 => "md5",
            Self::Sha256 => "sha256",
            Self::Sha3512 => "sha3-512",
            Self::Scrypt => "scrypt",
        }
    }

    /// Number of bytes in one hash
    pub fn width(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha256 => 32,
            Self::Sha3512 => 64,
            Self::Scrypt => 64,
        }
    }

    /// Checks that rainbow tables can use this algorithm (md5, sha256 and sha3-512 only)
    ///
    /// # Errors
    ///
    /// PassCrackerError::InvalidParameter for scrypt
    pub fn check_table_support(self) -> Result<()> {
        match self {
            Self::Md5 | Self::Sha256 | Self::Sha3512 => Ok(()),
            Self::Scrypt => Err(PassCrackerError::InvalidParameter {
                name: "algorithm",
                reason: "scrypt can not be used for rainbow tables (use md5, sha256 or sha3-512)",
            }),
        }
    }

    /// Hashes one password
    ///
    /// # Errors
    ///
    /// Only scrypt can fail with [PassCrackerError::ScryptParams] or [PassCrackerError::ScryptOutput] and neither can happen with the fixed parameters used here
    ///
    /// # Examples
    ///
    /// ```
    /// use pass_cracker_core::Algorithm;
    /// let digest = Algorithm::Md5.hash(b"abcd")?;
    /// assert_eq!(hex::encode(digest), "e2fc714c4727ee9395f324cd2e7f331f");
    /// # Ok::<(), pass_cracker_core::PassCrackerError>(())
    /// ```
    pub fn hash(self, password: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Md5 => Ok(digest::<md5::Md5>(password)),
            Self::Sha256 => Ok(digest::<sha2::Sha256>(password)),
            Self::Sha3512 => Ok(digest::<sha3::Sha3_512>(password)),
            Self::Scrypt => scrypt_key(password),
        }
    }
}

/// One generic implementation for every Digest algorithm
fn digest<D: Digest>(password: &[u8]) -> Vec<u8> {
    D::digest(password).to_vec()
}

fn scrypt_key(password: &[u8]) -> Result<Vec<u8>> {
    let params = scrypt::Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, SCRYPT_LEN)?;
    let mut key = vec![0u8; SCRYPT_LEN];
    scrypt::scrypt(password, &SCRYPT_SALT, &params, &mut key)?;
    Ok(key)
}

impl FromStr for Algorithm {
    type Err = PassCrackerError;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "md5" => Ok(Self::Md5),
            "sha256" => Ok(Self::Sha256),
            "sha3-512" => Ok(Self::Sha3512),
            "scrypt" => Ok(Self::Scrypt),
            other => Err(PassCrackerError::UnknownAlgorithm(other.to_owned())),
        }
    }
}
