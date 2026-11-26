//! Building a rainbow table from a file of seed passwords

use crate::algorithm::Algorithm;
use crate::error::{PassCrackerError, Result};
use crate::hashing::PasswordList;
use crate::rainbow_table::RainbowHeader;
use crate::reduction::Reducer;
use crate::thread_helpers::map_chunks;

/// Builds a whole rainbow table (header then one start/end pair per seed) and returns its bytes
///
/// L is the length of the seeds and no seeds gives a table with only a header. Each thread builds one chunk of the seeds and the chunks come back in seed order so the table is the same for any thread count. Nothing is returned unless every chain was built so the caller never writes a broken file
///
/// # Errors
///
/// PassCrackerError::InvalidParameter for scrypt, num_links of 0 or threads of 0, UnsupportedPasswordLength for empty seeds, InvalidSeedCharacter for a byte outside 32 to 126, or WorkerPanicked
pub fn generate_rainbow_table(
    seeds: &PasswordList,
    algorithm: Algorithm,
    num_links: u128,
    threads: usize,
) -> Result<Vec<u8>> {
    algorithm.check_table_support()?;
    if num_links == 0 {
        return Err(PassCrackerError::InvalidParameter {
            name: "num-links",
            reason: "must be greater than 0",
        });
    }
    for (index, seed) in seeds.passwords().iter().enumerate() {
        for &byte in seed.as_bytes() {
            if !(b' '..=b'~').contains(&byte) {
                return Err(PassCrackerError::InvalidSeedCharacter {
                    line: index + 1,
                    byte,
                });
            }
        }
    }
    tracing::info!(
        algorithm = algorithm.name(),
        seeds = seeds.len(),
        password_len = seeds.password_len(),
        num_links = %num_links,
        threads,
        "generating rainbow table"
    );

    let header = RainbowHeader {
        algorithm,
        password_len: seeds.password_len(),
        num_links,
    };
    let mut table = Vec::new();
    header.write(&mut table)?;

    if seeds.is_empty() {
        tracing::warn!("no seeds, the table will only have a header");
        return Ok(table);
    }
    // Fails for empty seeds (L = 0)
    let reducer = Reducer::new(seeds.password_len())?;
    let chunks = map_chunks(seeds.passwords(), threads, |chunk| {
        let mut buf = Vec::new();
        for seed in chunk {
            let mut password = seed.as_bytes().to_vec();
            walk_chain(&mut password, algorithm, &reducer, 0, num_links)?;
            buf.extend_from_slice(seed.as_bytes());
            buf.extend_from_slice(&password);
        }
        Ok(buf)
    })?;
    for chunk in chunks {
        table.extend_from_slice(&chunk);
    }
    tracing::info!(chains = seeds.len(), "built rainbow table");
    Ok(table)
}

/// Moves password along its chain from position from to position to: p_{k+1} = R(H(p_k), k)
///
/// # Errors
///
/// Anything from Algorithm::hash or Reducer::reduce
pub(crate) fn walk_chain(
    password: &mut [u8],
    algorithm: Algorithm,
    reducer: &Reducer,
    from: u128,
    to: u128,
) -> Result<()> {
    for link in from..to {
        let digest = algorithm.hash(password)?;
        reducer.reduce(&digest, link, password)?;
    }
    Ok(())
}
