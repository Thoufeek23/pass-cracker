//! Random password generation

use std::io::Write;
use std::sync::mpsc;
use std::thread;

use rand::Rng;

use crate::error::{PassCrackerError, Result};
use crate::thread_helpers::{drain_to_writer, join_all, Batch};

/// First character of the default is space (byte 32)
const FIRST_CHAR: u8 = b' ';
/// Last character of the default is ~ (byte 126)
const LAST_CHAR: u8 = b'~';
/// Passwords per message sent to the writer
const BATCH: usize = 4096;

/// Writes num random passwords
///
/// Passwords are drawn independently
///
/// # Errors
///
/// PassCrackerError::InvalidParameter if chars, num or threads is 0, PassCrackerError::Io if writing fails and PassCrackerError::WorkerPanicked if a worker thread panics
///
/// # Examples
///
/// ```
/// use pass_cracker_core::generate_passwords;
/// let mut out = Vec::new();
/// generate_passwords(4, 10, 2, &mut out)?;
/// assert_eq!(out.iter().filter(|&&b| b == b'\n').count(), 10);
/// # Ok::<(), pass_cracker_core::PassCrackerError>(())
/// ```
pub fn generate_passwords<W: Write>(
    chars: u8,
    num: usize,
    threads: usize,
    out: &mut W,
) -> Result<()> {
    if chars == 0 {
        return Err(PassCrackerError::InvalidParameter {
            name: "chars",
            reason: "must be greater than 0",
        });
    }
    if num == 0 {
        return Err(PassCrackerError::InvalidParameter {
            name: "num",
            reason: "must be greater than 0",
        });
    }
    if threads == 0 {
        return Err(PassCrackerError::InvalidParameter {
            name: "threads",
            reason: "must be greater than 0",
        });
    }

    let workers = threads.min(num);
    let (base, extra) = (num / workers, num % workers);
    tracing::debug!(chars, num, threads, workers, "generating passwords");

    thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let handles: Vec<_> = (0..workers)
            .map(|i| {
                let share = base + usize::from(i < extra);
                let tx = tx.clone();
                scope.spawn(move || produce(usize::from(chars), share, &tx))
            })
            .collect();
        drop(tx); // the receiver ends only when every sender is gone
        let written = drain_to_writer(rx, out);
        let joined = join_all(handles);
        written.and(joined)
    })?;

    out.flush()?;
    tracing::info!(num, chars, "generated passwords");
    Ok(())
}

/// generates count passwords and sends them in batches
fn produce(chars: usize, count: usize, tx: &mpsc::Sender<Batch>) {
    let mut rng = rand::rng();
    let mut remaining = count;
    while remaining > 0 {
        let n = remaining.min(BATCH);
        let mut buf = Vec::with_capacity(n * (chars + 1));
        for _ in 0..n {
            buf.extend((0..chars).map(|_| rng.random_range(FIRST_CHAR..=LAST_CHAR)));
            buf.push(b'\n');
        }
        if tx.send(Ok(buf)).is_err() {
            return; // the writer gave up
        }
        remaining -= n;
    }
}
