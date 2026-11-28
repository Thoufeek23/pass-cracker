//! Cracking hashes against a rainbow table
//!
//! For each hash every position k is tried from the last link back to 0. assuming the hash is H(p_k), reducing it to p_{k+1}, go to the end of the chain and look that end up in the table. A matching end only says which chain to look in so the chain is rebuilt from its start to p_k and H(p_k) is checked against the hash before it is reported

use std::collections::HashMap;

use crate::algorithm::Algorithm;
use crate::error::{PassCrackerError, Result};
use crate::gen_table::walk_chain;
use crate::hashfile::HashFile;
use crate::rainbow_table::RainbowTable;
use crate::reduction::Reducer;
use crate::thread_helpers::map_chunks;

/// Cracks every hash in hashes against table and returns the output
///
/// The output is empty when nothing cracked. The hashes are split into one chunk per thread and every thread searches the same read-only table. A hash that appears twice and cracks is reported twice
///
/// # Errors
///
/// PassCrackerError::TableMismatch (naming both sides) if the hashes file's algorithm or password length is not the table's, checked before any search. InvalidParameter if threads is 0, or WorkerPanicked
pub fn crack(table: &RainbowTable, hashes: &HashFile, threads: usize) -> Result<Vec<u8>> {
    let header = &table.header;
    let nothing_to_search = table.chains.is_empty() || hashes.hashes.is_empty();
    // The mismatch check comes before any early return so a wrong file is always refused.
    // An empty table or hashes file stores password length 0 (there was no password to take a length from) so the length is only compared when both sides have entries
    let length_mismatch = !nothing_to_search && hashes.header.password_len != header.password_len;
    if hashes.header.algorithm != header.algorithm || length_mismatch {
        return Err(PassCrackerError::TableMismatch {
            table_algorithm: header.algorithm.name(),
            table_len: header.password_len,
            hashes_algorithm: hashes.header.algorithm.name(),
            hashes_len: hashes.header.password_len,
        });
    }
    if nothing_to_search {
        tracing::warn!("nothing to search");
        return Ok(Vec::new());
    }

    let mut ends: HashMap<&[u8], Vec<&[u8]>> = HashMap::new();
    for (start, end) in &table.chains {
        ends.entry(end).or_default().push(start);
    }
    let reducer = Reducer::new(header.password_len)?;
    tracing::info!(
        algorithm = header.algorithm.name(),
        chains = table.chains.len(),
        hashes = hashes.hashes.len(),
        threads,
        "cracking"
    );

    let chunks = map_chunks(&hashes.hashes, threads, |chunk| {
        let mut lines = Vec::new();
        for hash in chunk {
            if let Some(password) = find(hash, header.algorithm, header.num_links, &reducer, &ends)?
            {
                lines.extend_from_slice(hex::encode(hash).as_bytes());
                lines.push(b'\t');
                lines.extend_from_slice(&password);
                lines.push(b'\n');
            }
        }
        Ok(lines)
    })?;
    Ok(chunks.concat())
}

/// Finds a password whose hash is target or None
fn find(
    target: &[u8],
    algorithm: Algorithm,
    num_links: u128,
    reducer: &Reducer,
    ends: &HashMap<&[u8], Vec<&[u8]>>,
) -> Result<Option<Vec<u8>>> {
    let mut candidate = vec![0u8; usize::from(reducer.password_len())];
    // The last position is the cheapest to check (one reduction to the end) so starting there
    for position in (0..num_links).rev() {
        // Assuming target == H(p_position), so p_{position + 1} = R(target, position)
        reducer.reduce(target, position, &mut candidate)?;
        walk_chain(&mut candidate, algorithm, reducer, position + 1, num_links)?;

        let Some(starts) = ends.get(candidate.as_slice()) else {
            continue;
        };
        for start in starts {
            // Rebuild the chain up to p_position and confirm H(p_position) == target
            let mut password = start.to_vec();
            walk_chain(&mut password, algorithm, reducer, 0, position)?;
            if algorithm.hash(&password)? == target {
                return Ok(Some(password));
            }
        }
    }
    Ok(None)
}
