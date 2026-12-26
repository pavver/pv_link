//! Native tokio WebSocket peer for testing the wasm32 browser client (`tests/browser.rs`).
//!
//! Binds `127.0.0.1:0`, prints `PV_LINK_PEER <addr> <server_public_key_hex>` on stdout and
//! flushes, then accepts `pv_link` connections until stopped.

use pv_link::{
    AcceptAll, ConnectionHandle, Incoming, Keypair, Priority, ServerConfig, ServerConnection,
    TransportError,
};
use std::io::Write;
use std::sync::Arc;
use tokio::net::TcpListener;

const PROTOCOL_NAME: &str = "TEST";
const PROTOCOL_VERSION: &str = "1";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let keypair = Keypair::generate()?;
    let key_hex = encode_hex(keypair.public.as_bytes());
    let config = Arc::new(ServerConfig::new(PROTOCOL_NAME, PROTOCOL_VERSION, keypair)?);
    let auth: Arc<dyn pv_link::ServerAuth> = Arc::new(AcceptAll);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "PV_LINK_PEER {addr} {key_hex}")?;
    stdout.flush()?;
    drop(stdout);

    loop {
        let (tcp, _) = listener.accept().await?;
        let config = Arc::clone(&config);
        let auth = Arc::clone(&auth);
        tokio::spawn(async move {
            let ws = match tokio_tungstenite::accept_async(tcp).await {
                Ok(ws) => ws,
                Err(error) => {
                    tracing::debug!("ws accept failed: {error}");
                    return;
                }
            };
            let conn = match pv_link::accept(ws, config, auth).await {
                Ok(conn) => conn,
                Err(error) => {
                    tracing::debug!("pv_link accept failed: {error}");
                    return;
                }
            };
            serve_connection(conn).await;
        });
    }
}

/// Serve requests and events on one authenticated connection until it closes.
async fn serve_connection(mut conn: ServerConnection) {
    let handle = conn.handle;
    while let Some(incoming) = conn.incoming.recv().await {
        match incoming {
            Incoming::Request { id, payload, .. } => {
                let handle = handle.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_request(&handle, id, payload).await {
                        tracing::debug!(request_id = id, "request handler failed: {error}");
                    }
                });
            }
            Incoming::Event { payload, .. } => {
                if payload == b"ping-event"
                    && let Err(error) = handle
                        .push_event(b"pong-event".to_vec(), Priority::Normal)
                        .await
                {
                    tracing::debug!("push_event failed: {error}");
                }
            }
            Incoming::Body { .. } | Incoming::BodyEnd { .. } | Incoming::Cancel { .. } => {}
        }
    }
}

/// Dispatch one incoming request: `ask-me`, `stream:N`, or echo.
async fn handle_request(
    handle: &ConnectionHandle,
    id: u32,
    payload: Vec<u8>,
) -> Result<(), TransportError> {
    if payload == b"ask-me" {
        let reply = handle
            .request(b"from-server".to_vec(), Priority::Normal)
            .await?;
        return handle.respond(id, reply).await;
    }
    if let Some(rest) = payload.strip_prefix(b"stream:")
        && let Ok(text) = std::str::from_utf8(rest)
        && let Ok(count) = text.parse::<usize>()
    {
        for i in 0..count {
            handle
                .stream_item(id, format!("item-{i}").into_bytes())
                .await?;
        }
        return handle.stream_end(id, None).await;
    }
    handle.respond(id, payload).await
}

/// Encode bytes as lowercase hexadecimal.
fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
