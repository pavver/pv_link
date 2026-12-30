//! Tokio WebSocket frontend feeding pushed frames into a blocking [`Hub`].

use futures_util::{SinkExt, StreamExt};
use pv_link::client::{Endpoint, EndpointId, EndpointKind, ServerProfile};
use pv_link::{ClientConfig, FrameSink, Hub, NoAuth, PublicKey, TransportClient, TransportError};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;

/// Test timeout guard shared across hub integration tests.
pub const GUARD: Duration = Duration::from_secs(5);

struct TokioWsSink {
    tx: mpsc::UnboundedSender<Option<Message>>,
    closes: Arc<AtomicUsize>,
}

impl FrameSink for TokioWsSink {
    fn send_binary(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.tx
            .send(Some(Message::Binary(bytes.to_vec().into())))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "ws writer closed"))
    }

    fn send_text(&self, text: &str) -> std::io::Result<()> {
        self.tx
            .send(Some(Message::Text(text.to_string().into())))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "ws writer closed"))
    }

    fn close(&self) {
        self.closes.fetch_add(1, Ordering::SeqCst);
        if self.tx.send(None).is_err() {
            tracing::trace!("ws writer already closed");
        }
    }
}

/// Tokio WebSocket listener that forwards every accepted socket into a blocking [`Hub`].
pub struct HubWsServer {
    pub addr: SocketAddr,
    pub key: PublicKey,
    pub hub: Arc<Hub>,
    pub sink_closes: Arc<AtomicUsize>,
    shutdown: CancellationToken,
}

impl Drop for HubWsServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// Bind an ephemeral TCP listener and feed WebSocket frames into `hub`.
pub async fn start_hub_ws_server(
    hub: Hub,
    key: PublicKey,
) -> Result<HubWsServer, Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hub = Arc::new(hub);
    let accept_hub = Arc::clone(&hub);
    let shutdown = CancellationToken::new();
    let shutdown_task = shutdown.clone();
    let sink_closes = Arc::new(AtomicUsize::new(0));
    let closes = Arc::clone(&sink_closes);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_task.cancelled() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let hub = Arc::clone(&accept_hub);
                    let closes = Arc::clone(&closes);
                    tokio::spawn(async move {
                        let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                        let (mut ws_sink, mut ws_stream) = ws.split();
                        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Option<Message>>();
                        let writer = tokio::spawn(async move {
                            while let Some(item) = out_rx.recv().await {
                                match item {
                                    Some(msg) => {
                                        if ws_sink.send(msg).await.is_err() {
                                            break;
                                        }
                                    }
                                    None => {
                                        if ws_sink.close().await.is_err() {
                                            tracing::trace!("ws close failed");
                                        }
                                        break;
                                    }
                                }
                            }
                        });

                        let Ok(feeder) = hub.accept(Box::new(TokioWsSink {
                            tx: out_tx,
                            closes,
                        })) else {
                            writer.abort();
                            return;
                        };

                        while let Some(frame) = ws_stream.next().await {
                            match frame {
                                Ok(Message::Binary(b)) => {
                                    if feeder.feed(b.to_vec()).is_err() {
                                        break;
                                    }
                                }
                                Ok(Message::Text(t)) => {
                                    if feeder.feed_text(t.to_string()).is_err() {
                                        break;
                                    }
                                }
                                Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
                                Ok(Message::Close(_)) | Err(_) => break,
                            }
                        }
                        feeder.disconnected();
                        writer.abort();
                    });
                }
            }
        }
    });

    Ok(HubWsServer {
        addr,
        key,
        hub,
        sink_closes,
        shutdown,
    })
}

/// Build a tokio `TransportClient` pointing at `addr` with pinned `server_key`.
pub fn connect_tokio_client(
    addr: SocketAddr,
    server_key: PublicKey,
    profile_id: &str,
) -> Result<TransportClient, TransportError> {
    let mut cfg = ClientConfig::new("TEST", "1")?;
    cfg.request_timeout = GUARD;
    let client = TransportClient::new(cfg, Arc::new(NoAuth), Arc::new(MemoryKeyStore::new()));
    let profile = ServerProfile {
        id: profile_id.into(),
        endpoints: vec![Endpoint {
            id: EndpointId::new("lan"),
            url: format!("ws://{addr}/ws"),
            kind: EndpointKind::Local { ssids: Vec::new() },
            enabled: true,
        }],
        server_key: Some(server_key),
        forced_endpoint: None,
    };
    client.set_profile(profile)?;
    Ok(client)
}

/// Wait until `client` reaches an online state.
pub async fn wait_connected(
    client: &TransportClient,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut rx = client.state();
    tokio::time::timeout(GUARD, async {
        while !rx.borrow().is_online() {
            rx.changed().await?;
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    Ok(())
}

use pv_link::MemoryKeyStore;
