//! The shared store of uploaded rainbow tables
//!
//! Every crack reads all the tables and only an upload writes one so this is an Arc<RwLock<...>>. Each table is stored as a TableSearcher (built once at upload) behind an Arc so a crack can clone the handles and let go of the read lock before cracking

use std::sync::{Arc, RwLock};

use pass_cracker_core::TableSearcher;

use crate::error::ServerError;

/// A handle to the tables shared by every connection
#[derive(Clone)]
pub struct TableStore {
    tables: Arc<RwLock<Vec<Arc<TableSearcher>>>>,
}

impl TableStore {
    /// An empty store
    pub fn new() -> Self {
        Self {
            tables: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Adds one table and keeps it for the life of the server (upload order is kept)
    ///
    /// # Errors
    ///
    /// ServerError::Compute if the lock was poisoned by a panicked holder
    pub fn add(&self, table: TableSearcher) -> Result<(), ServerError> {
        let mut guard = self
            .tables
            .write()
            .map_err(|_| ServerError::Compute("table store lock poisoned".to_owned()))?;
        guard.push(Arc::new(table));
        Ok(())
    }

    /// Returns the tables uploaded so far, in upload order
    ///
    /// The read lock is only held while cloning the handles so it is never held while cracking
    ///
    /// # Errors
    ///
    /// ServerError::Compute if the lock was poisoned by a panicked holder
    pub fn snapshot(&self) -> Result<Vec<Arc<TableSearcher>>, ServerError> {
        let guard = self
            .tables
            .read()
            .map_err(|_| ServerError::Compute("table store lock poisoned".to_owned()))?;
        Ok(guard.clone())
    }
}
