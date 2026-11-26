//! Reading a passwords file and writing the hash file

use std::io::{BufRead, Write};
use std::thread;

use crate::algorithm::Algorithm;
use crate::error::{PassCrackerError, Result};
use crate::hashfile::Header;

/// A list of passwords that all the passwords have the same length
#[derive(Debug)]
pub struct PasswordList {
    passwords: Vec<String>,
    password_len: u8,
}

impl PasswordList {
    /// Reads one password per line and the first line's length in bytes becomes the length of every password (SInce the length of all passwords in a file are same)
    ///
    /// An empty input is valid and gives Spassword_len() == 0
    ///
    /// # Errors
    ///
    /// PassCrackerError::PasswordTooLong if the first line exceeds 255 bytes, PassCrackerError::PasswordLengthMismatch if a some other line has a different length, PassCrackerError::Io on read failure
    ///
    /// # Examples
    ///
    /// ```
    /// use pass_cracker_core::PasswordList;
    /// let list = PasswordList::read("abcd\nwxyz\n".as_bytes())?;
    /// assert_eq!((list.len(), list.password_len()), (2, 4));
    /// assert!(PasswordList::read("abcd\nxy\n".as_bytes()).is_err());
    /// # Ok::<(), pass_cracker_core::PassCrackerError>(())
    /// ```
    pub fn read<R: BufRead>(input: R) -> Result<Self> {
        let mut passwords = Vec::new();
        let mut expected: Option<usize> = None;

        for (index, line) in input.lines().enumerate() {
            let line = line?;
            match expected {
                None => {
                    if line.len() > usize::from(u8::MAX) {
                        return Err(PassCrackerError::PasswordTooLong { len: line.len() });
                    }
                    expected = Some(line.len());
                }
                Some(len) if len != line.len() => {
                    return Err(PassCrackerError::PasswordLengthMismatch {
                        line: index + 1,
                        expected: len,
                        got: line.len(),
                    });
                }
                Some(_) => {}
            }
            passwords.push(line);
        }

        let password_len =
            u8::try_from(expected.unwrap_or(0)).map_err(|_| PassCrackerError::PasswordTooLong {
                len: expected.unwrap_or(0),
            })?;
        if passwords.is_empty() {
            tracing::warn!("input contains no passwords; the hash file will be empty");
        }
        tracing::info!(count = passwords.len(), password_len, "read passwords");
        Ok(Self {
            passwords,
            password_len,
        })
    }

    /// Number of passwords
    pub fn len(&self) -> usize {
        self.passwords.len()
    }

    /// Whether the list has no passwords
    pub fn is_empty(&self) -> bool {
        self.passwords.is_empty()
    }

    /// Length in bytes shared by every password (0 if empty)
    pub fn password_len(&self) -> u8 {
        self.password_len
    }

    /// The passwords in file order
    pub fn passwords(&self) -> &[String] {
        &self.passwords
    }
}

/// Writes a complete hash file (header, then hashes) for list
///
/// The passwords are split into one chunk per worker. Every worker hashes its own chunk inside a scoped thread and gives back the bytes (using join), so the hashes come back to the file in the same order as the passwords no matter how the threads get scheduled
///
/// # Errors
///
/// PassCrackerError::InvalidParameter if threads is 0, PassCrackerError::Io if writing fails, a scrypt error from Algorithm::hash, or PassCrackerError::WorkerPanicked
pub fn hash_passwords<W: Write>(
    list: &PasswordList,
    algorithm: Algorithm,
    threads: usize,
    out: &mut W,
) -> Result<()> {
    if threads == 0 {
        return Err(PassCrackerError::InvalidParameter {
            name: "threads",
            reason: "must be greater than 0",
        });
    }
    tracing::info!(
        algorithm = algorithm.name(),
        count = list.len(),
        threads,
        "hashing passwords"
    );

    // max(1) because chunks() panics on a chunk size of 0 (a empty list)
    let chunk_size = list.passwords.len().div_ceil(threads).max(1);

    // Spawn every worker first and only then join
    let results: Vec<Result<Vec<u8>>> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for chunk in list.passwords.chunks(chunk_size) {
            handles.push(scope.spawn(move || hash_chunk(chunk, algorithm)));
        }

        // join gives Err if the thread panicked, so we turn that into our error
        let mut results = Vec::new();
        for handle in handles {
            match handle.join() {
                Ok(result) => results.push(result),
                Err(_) => results.push(Err(PassCrackerError::WorkerPanicked)),
            }
        }
        results
    });

    // Hashing everything before writing so a failure means nothing is written in the file
    let mut hashes = Vec::with_capacity(results.len());
    for result in results {
        hashes.push(result?);
    }

    Header {
        algorithm,
        password_len: list.password_len,
    }
    .write(out)?;
    for bytes in &hashes {
        out.write_all(bytes)?;
    }
    out.flush()?;
    tracing::info!(count = list.len(), "wrote hashes");
    Ok(())
}

/// Helper function to hash every password in the chunk, in order and into one buffer
fn hash_chunk(chunk: &[String], algorithm: Algorithm) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(chunk.len() * algorithm.width());
    for password in chunk {
        buf.extend_from_slice(&algorithm.hash(password.as_bytes())?);
    }
    Ok(buf)
}
