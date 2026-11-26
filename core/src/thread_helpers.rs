//! This is shared by the multi-threaded commands (one writer drains a channel while scoped workers produce batches of bytes)

use std::io::Write;
use std::sync::mpsc::Receiver;
use std::thread::{self, ScopedJoinHandle};

use crate::error::{PassCrackerError, Result};

/// A batch of output bytes or the error that stopped a worker
pub(crate) type Batch = Result<Vec<u8>>;

/// Writes batches as they are done
///
/// Returning early drops the receiver which makes every worker's next send fail so they stop
pub(crate) fn drain_to_writer<W: Write>(rx: Receiver<Batch>, out: &mut W) -> Result<()> {
    for batch in rx {
        out.write_all(&batch?)?;
    }
    Ok(())
}

/// Splits items into one chunk per thread and runs work on each chunk in its own scoped thread and returns the outputs in chunk order
///
/// Every worker is spawned before any is joined so the chunks really run at the same time. Because the results come back through join in chunk order the combined output is the same for any thread count
///
/// # Errors
///
/// PassCrackerError::InvalidParameter if threads is 0, the first error any worker returned or PassCrackerError::WorkerPanicked
pub(crate) fn map_chunks<T, O, F>(items: &[T], threads: usize, work: F) -> Result<Vec<O>>
where
    T: Sync,
    O: Send,
    F: Fn(&[T]) -> Result<O> + Sync,
{
    if threads == 0 {
        return Err(PassCrackerError::InvalidParameter {
            name: "threads",
            reason: "must be greater than 0",
        });
    }
    // max(1) because chunks() panics on a chunk size of 0 (an empty list)
    let chunk_size = items.len().div_ceil(threads).max(1);
    let work = &work;

    let results: Vec<Result<O>> = thread::scope(|scope| {
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .map(|chunk| scope.spawn(move || work(chunk)))
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap_or(Err(PassCrackerError::WorkerPanicked)))
            .collect()
    });
    results.into_iter().collect()
}

/// Joins every worker amd a panic in any of them becomes an error
pub(crate) fn join_all(handles: Vec<ScopedJoinHandle<'_, ()>>) -> Result<()> {
    let mut panicked = false;
    for handle in handles {
        if handle.join().is_err() {
            panicked = true;
        }
    }
    if panicked {
        Err(PassCrackerError::WorkerPanicked)
    } else {
        Ok(())
    }
}
