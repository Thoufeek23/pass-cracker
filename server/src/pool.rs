//! The cracking worker pool
//!
//! A crack request is split into one job per worker (each gets part of the hashes) so one big request can use the whole pool

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

use pass_cracker_core::{Algorithm, HashFile, TableSearcher};
use tokio::sync::oneshot;

use crate::cache::HashCache;
use crate::error::ServerError;

/// One cracking job
struct Job {
    tables: Vec<Arc<TableSearcher>>,
    algorithm: Algorithm,
    password_len: u8,
    hashes: Vec<Vec<u8>>,
    cache: Option<Arc<HashCache>>,
    respond: oneshot::Sender<Vec<u8>>,
}

/// A fixed pool of cracking threads
pub struct ComputePool {
    sender: Sender<Job>,
    threads: usize,
}

impl ComputePool {
    /// Starts threads worker threads that all take jobs from one shared channel
    pub fn new(threads: usize) -> Self {
        let (sender, receiver) = mpsc::channel::<Job>();
        let receiver = Arc::new(Mutex::new(receiver));
        for id in 0..threads {
            let receiver = Arc::clone(&receiver);
            thread::spawn(move || worker(id, &receiver));
        }
        Self { sender, threads }
    }

    /// Cracks a hashes file against the tables on the pool and returns the response payload
    ///
    /// # Errors
    ///
    /// ServerError::Compute if the pool is gone or a worker dropped a job
    pub async fn crack(
        &self,
        tables: Vec<Arc<TableSearcher>>,
        hashes: HashFile,
        cache: Option<Arc<HashCache>>,
    ) -> Result<Vec<u8>, ServerError> {
        let algorithm = hashes.header.algorithm;
        let password_len = hashes.header.password_len;

        let tables: Vec<Arc<TableSearcher>> = tables
            .into_iter()
            .filter(|t| t.algorithm() == algorithm && t.password_len() == password_len)
            .collect();

        let count = hashes.hashes.len();
        let mut chunk_size = count / self.threads;
        if chunk_size * self.threads < count {
            chunk_size += 1;
        }
        let chunk_size = chunk_size.max(1);
        let mut answers = Vec::new();
        for chunk in hashes.hashes.chunks(chunk_size) {
            let (respond, answer) = oneshot::channel();
            let job = Job {
                tables: tables.clone(),
                algorithm,
                password_len,
                hashes: chunk.to_vec(),
                cache: cache.clone(),
                respond,
            };
            self.sender
                .send(job)
                .map_err(|_| ServerError::Compute("compute pool has shut down".to_owned()))?;
            answers.push(answer);
        }

        let mut out = Vec::new();
        for answer in answers {
            let lines = answer
                .await
                .map_err(|_| ServerError::Compute("a cracking job failed".to_owned()))?;
            out.extend_from_slice(&lines);
        }

        if out.is_empty() {
            Ok(b"No passwords found.".to_vec())
        } else {
            Ok(out)
        }
    }
}

/// One worker yo take a job, crack it, send the result, repeat
fn worker(id: usize, receiver: &Arc<Mutex<Receiver<Job>>>) {
    loop {
        let job = {
            let guard = match receiver.lock() {
                Ok(guard) => guard,
                Err(_) => break,
            };
            guard.recv()
        };
        let job = match job {
            Ok(job) => job,
            Err(_) => break,
        };
        let Job {
            tables,
            algorithm,
            password_len,
            hashes,
            cache,
            respond,
        } = job;
        let result = thread::scope(|s| {
            s.spawn(|| run_crack(&tables, algorithm, password_len, &hashes, cache.as_deref()))
                .join()
        });
        match result {
            Ok(lines) => {
                let _ = respond.send(lines);
            }
            Err(_) => tracing::error!(worker = id, "a cracking job panicked; worker keeps going"),
        }
    }
}

/// Cracks some hashes against the matching tables and returns the hex/tab/password lines
fn run_crack(
    tables: &[Arc<TableSearcher>],
    algorithm: Algorithm,
    password_len: u8,
    hashes: &[Vec<u8>],
    cache: Option<&HashCache>,
) -> Vec<u8> {
    let mut out = Vec::new();
    for hash in hashes {
        let key = cache_key(algorithm.name(), password_len, hash);

        if let Some(cache) = cache {
            if let Some(password) = cache.get(&key) {
                tracing::debug!(hash = %hex::encode(hash), "cache hit");
                append_line(&mut out, hash, &password);
                continue;
            }
        }

        for table in tables {
            match table.find(hash) {
                Ok(Some(password)) => {
                    if let Some(cache) = cache {
                        let cost = (hash.len() + password.len()) as i64;
                        cache.insert(key, password.clone(), cost);
                    }
                    append_line(&mut out, hash, &password);
                    break;
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(%error, "skipping a table that failed to search");
                }
            }
        }
    }
    out
}

/// A cache key that is unique to this algorithm, password length and hash
fn cache_key(algorithm: &str, password_len: u8, hash: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(algorithm.len() + 1 + hash.len());
    key.extend_from_slice(algorithm.as_bytes());
    key.push(password_len);
    key.extend_from_slice(hash);
    key
}

/// Adds one line in the crack output format (hex, a tab, the password)
fn append_line(out: &mut Vec<u8>, hash: &[u8], password: &[u8]) {
    out.extend_from_slice(hex::encode(hash).as_bytes());
    out.push(b'\t');
    out.extend_from_slice(password);
    out.push(b'\n');
}
