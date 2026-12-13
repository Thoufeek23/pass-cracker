//! An optional cache of already-cracked hashes
//!
//! With --cache-size a cracked hash and its password are kept so the same hash later is answered without cracking again. An entry costs the hash length plus the password length in bytes and stretto keeps the total at or below the limit by evicting. stretto does its own locking so there is no lock here

use stretto::{Cache, CacheBuilder};

use crate::error::ServerError;

/// A byte-bounded cache from a hash to its recovered password
pub struct HashCache {
    inner: Cache<Vec<u8>, Vec<u8>>,
}

impl HashCache {
    /// Builds a cache that holds at most `max_bytes` bytes of entries
    ///
    /// # Errors
    ///
    /// ServerError::Startup if the byte bound does not fit stretto's cost type or stretto refuses it
    pub fn new(max_bytes: usize) -> Result<Self, ServerError> {
        let max_cost = i64::try_from(max_bytes)
            .map_err(|_| ServerError::Startup("cache size is too large".to_owned()))?;
        // stretto wants a number of counters (about ten per entry) and entries are tens of bytes
        let num_counters = (max_bytes / 8).clamp(16, 1_000_000);
        // stretto adds its own bookkeeping size to every cost by default so a small cache would
        // hold almost nothing. The spec says the cost is only hash + password length so turn it off
        let inner = CacheBuilder::new(num_counters, max_cost)
            .set_ignore_internal_cost(true)
            .finalize()
            .map_err(|e| ServerError::Startup(format!("cache init failed: {e}")))?;
        Ok(Self { inner })
    }

    /// Returns the cached password for a hash if there is one
    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.get(key).map(|value| value.value().clone())
    }

    /// Stores a hash and its password at the given cost (hash length plus password length)
    ///
    /// An entry that costs more than the whole cache is rejected by stretto and simply not stored
    pub fn insert(&self, key: Vec<u8>, value: Vec<u8>, cost: i64) {
        self.inner.insert(key, value, cost);
        // Apply the buffered insert so the next request sees it
        let _ = self.inner.wait();
    }
}
