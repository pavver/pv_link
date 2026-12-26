//! Shared test server helpers used by integration tests.

use pv_link::auth::ServerAuth;
use pv_link::crypto::PublicKey;
use pv_link::{ServerConfig, ServerConnection};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// Raw tokio server that hands every accepted `ServerConnection` over a channel.
pub struct RawServer {
    pub addr: SocketAddr,
    pub key: PublicKey,
    pub connections: mpsc::Receiver<ServerConnection>,
    shutdown: CancellationToken,
}

impl Drop for RawServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// Bind an ephemeral TCP listener and accept `pv_link` WebSocket connections using `config` and `auth`.
pub async fn start_raw_server(
    config: ServerConfig,
    auth: Arc<dyn ServerAuth>,
) -> Result<RawServer, Box<dyn std::error::Error + Send + Sync>> {
    let key = config.server_key.public;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let config = Arc::new(config);
    let (tx, rx) = mpsc::channel(8);
    let shutdown = CancellationToken::new();
    let shutdown_task = shutdown.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_task.cancelled() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let config = Arc::clone(&config);
                    let auth = Arc::clone(&auth);
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                        if let Ok(conn) = pv_link::accept(ws, config, auth).await
                            && tx.send(conn).await.is_err()
                        {
                            tracing::debug!("test server connection receiver dropped");
                        }
                    });
                }
            }
        }
    });

    Ok(RawServer {
        addr,
        key,
        connections: rx,
        shutdown,
    })
}
