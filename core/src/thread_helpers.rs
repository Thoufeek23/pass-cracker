//! This is shared by the multi-threaded commands (one writer drains a channel while scoped workers produce batches of bytes)

use std::io::Write;
use std::sync::mpsc::Receiver;
use std::thread::ScopedJoinHandle;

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
