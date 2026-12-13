#![deny(clippy::unwrap_used, clippy::expect_used)]
#![warn(missing_docs)]
//! The pass-cracker network server
//!
//! Holds the uploaded rainbow tables in memory and cracks hashes against all of them. Each connection is its own tokio task so a slow client never blocks the others, and the cracking runs on a fixed thread pool off the runtime (see the pool module) capped at --compute-threads

mod cache;
mod error;
mod pool;
mod protocol;
mod store;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pass_cracker_core::{wire, HashFile, RainbowTable, TableSearcher};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub use error::ServerError;

use cache::HashCache;
use pool::ComputePool;
use protocol::{read_request, Request};
use store::TableStore;

/// How long drain keeps reading leftover request bytes after an error reply
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Most leftover request bytes drain will read and throw away
const DRAIN_LIMIT: usize = 16 << 20;

/// Server Configuration (one field per command-line option)
pub struct ServerConfig {
    /// IP address to bind
    pub bind: String,
    /// Port to bind
    pub port: u16,
    /// Total threads for cracking, across all clients
    pub compute_threads: usize,
    /// Threads for the async runtime
    pub async_threads: usize,
    /// Cache cracked hashes up to this many bytes (None or 0 means off)
    pub cache_size: Option<usize>,
}

/// State shared by every connection
#[derive(Clone)]
struct AppState {
    store: TableStore,
    pool: Arc<ComputePool>,
    cache: Option<Arc<HashCache>>,
}

/// Runs the server until it is killed
///
/// # Errors
///
/// ServerError::Startup if the runtime or cache cannot be built or ServerError::Io if binding the listener fails
pub fn run(config: ServerConfig) -> Result<(), ServerError> {
    let pool = Arc::new(ComputePool::new(config.compute_threads));
    let cache = match config.cache_size {
        Some(0) | None => None,
        Some(bytes) => Some(Arc::new(HashCache::new(bytes)?)),
    };
    tracing::info!(
        compute_threads = config.compute_threads,
        async_threads = config.async_threads,
        cache_bytes = config.cache_size.unwrap_or(0),
        "starting server"
    );
    let state = AppState {
        store: TableStore::new(),
        pool,
        cache,
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.async_threads)
        .enable_all()
        .build()
        .map_err(|e| ServerError::Startup(e.to_string()))?;

    runtime.block_on(serve(format!("{}:{}", config.bind, config.port), state))
}

/// Binds the listener and accepts connections forever (one task per connection)
async fn serve(address: String, state: AppState) -> Result<(), ServerError> {
    let listener = tokio::net::TcpListener::bind(&address).await?;
    tracing::info!(%address, "server listening");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::warn!(%error, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        tracing::debug!(%peer, "accepted connection");
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = handle(stream, peer, state).await {
                tracing::warn!(%peer, %error, "connection error");
            }
        });
    }
}

/// Serves one connection (read the request, write the response and let the stream close)
async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    state: AppState,
) -> Result<(), ServerError> {
    match process(&mut stream, peer, &state).await {
        Ok(response) => {
            stream.write_all(&response).await?;
            stream.flush().await?;
        }
        Err(error) => match error.client_message() {
            Some(message) => {
                tracing::warn!(%peer, %error, "request failed");
                let response = wire::build_response(wire::STATUS_ERR, message.as_bytes());
                stream.write_all(&response).await?;
                stream.flush().await?;
                drain(&mut stream).await;
            }
            None => return Err(error),
        },
    }
    Ok(())
}

/// Closes this side of the connection and removes whatever the client is still sending
async fn drain(stream: &mut TcpStream) {
    if stream.shutdown().await.is_err() {
        return;
    }
    tokio::select! {
        _ = async {
            let mut buf = [0u8; 8192];
            let mut total = 0;
            while total < DRAIN_LIMIT {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
        } => {}
        _ = tokio::time::sleep(DRAIN_TIMEOUT) => {}
    }
}

/// Reads one request and makes its success response or an error to send back as STATUS 1
async fn process(
    stream: &mut TcpStream,
    peer: SocketAddr,
    state: &AppState,
) -> Result<Vec<u8>, ServerError> {
    let request = {
        let mut reader = tokio::io::BufReader::new(&mut *stream);
        read_request(&mut reader).await?
    };
    match request {
        Request::Upload { name, payload } => {
            let (chains, searcher) = tokio::task::spawn_blocking(move || {
                let table = RainbowTable::read(payload.as_slice())?;
                let chains = table.chains.len();
                let searcher = if chains == 0 {
                    None
                } else {
                    Some(TableSearcher::new(&table)?)
                };
                Ok::<_, ServerError>((chains, searcher))
            })
            .await
            .map_err(|e| ServerError::Compute(format!("parsing the table failed: {e}")))??;
            match searcher {
                Some(searcher) => {
                    state.store.add(searcher)?;
                    tracing::info!(%peer, %name, chains, "stored table");
                }
                None => {
                    tracing::info!(%peer, %name, "uploaded table is empty, nothing stored");
                }
            }
            let message = format!("uploaded {name}");
            Ok(wire::build_response(wire::STATUS_OK, message.as_bytes()))
        }
        Request::Crack { payload } => {
            let hashes = tokio::task::spawn_blocking(move || HashFile::read(payload.as_slice()))
                .await
                .map_err(|e| ServerError::Compute(format!("parsing the hashes failed: {e}")))??;
            let count = hashes.hashes.len();
            let tables = state.store.snapshot()?;
            let result = state
                .pool
                .crack(tables, hashes, state.cache.clone())
                .await?;
            let cracked = if result == b"No passwords found." {
                0
            } else {
                result.iter().filter(|&&b| b == b'\n').count()
            };
            tracing::info!(
                %peer,
                hashes = count,
                cracked,
                "crack finished"
            );
            Ok(wire::build_response(wire::STATUS_OK, &result))
        }
    }
}
