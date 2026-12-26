//! End-to-end tests of the blocking server (`BlockingConnection::accept`) driven by pushed
//! WebSocket frames against `pv_link`'s tokio `TransportClient`.

use futures_util::{SinkExt, StreamExt};
use pv_link::client::{Endpoint, EndpointId, EndpointKind, ServerProfile};
use pv_link::{
    AuthDecision, AuthStep, BlockingAcceptAuth, BlockingConnection, BlockingServerConfig,
    ClientConfig, FrameSink, Incoming, Keypair, MemoryKeyStore, NoAuth, Priority, PublicKey,
    TransportClient, TransportError, TransportState,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const GUARD: Duration = Duration::from_secs(5);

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

struct PushedServer {
    addr: SocketAddr,
    key: PublicKey,
    accepted: mpsc::Receiver<Result<BlockingConnection, TransportError>>,
    shutdown: CancellationToken,
    /// How many times the device side closed a link through its sink.
    sink_closes: Arc<AtomicUsize>,
}

impl Drop for PushedServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start_pushed_server<A, F>(
    config: BlockingServerConfig,
    make_auth: F,
) -> Result<PushedServer, Box<dyn std::error::Error + Send + Sync>>
where
    A: BlockingAcceptAuth + 'static,
    F: Fn() -> A + Send + Sync + 'static,
{
    let key = config.server_key.public;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (accepted_tx, accepted_rx) = mpsc::channel(8);
    let shutdown = CancellationToken::new();
    let shutdown_task = shutdown.clone();
    let make_auth = Arc::new(make_auth);
    let sink_closes = Arc::new(AtomicUsize::new(0));
    let closes = Arc::clone(&sink_closes);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_task.cancelled() => break,
                res = listener.accept() => {
                    let Ok((tcp, _)) = res else { break };
                    let cfg = config.clone();
                    let auth = make_auth();
                    let accepted_tx = accepted_tx.clone();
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

                        let Ok((feeder, ready_rx)) =
                            BlockingConnection::accept(Box::new(TokioWsSink { tx: out_tx, closes }), cfg, auth)
                        else {
                            writer.abort();
                            return;
                        };

                        tokio::spawn(async move {
                            if let Ok(Ok(res)) =
                                tokio::task::spawn_blocking(move || ready_rx.recv()).await
                                && accepted_tx.send(res).await.is_err()
                            {
                                tracing::trace!("accepted receiver dropped");
                            }
                        });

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

    Ok(PushedServer {
        addr,
        key,
        accepted: accepted_rx,
        shutdown,
        sink_closes,
    })
}

fn connect_tokio_client(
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

async fn accept_ok(
    server: &mut PushedServer,
) -> Result<BlockingConnection, Box<dyn std::error::Error + Send + Sync>> {
    let res = tokio::time::timeout(GUARD, server.accepted.recv())
        .await?
        .ok_or("server closed before accepting")?;
    Ok(res?)
}

async fn wait_connected(client: &TransportClient) -> TestResult {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_and_response_both_ways() -> TestResult {
    let cfg = BlockingServerConfig::new("TEST", "1", Keypair::generate()?)?;
    let mut server = start_pushed_server(cfg, || NoAuth).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-1")?;
    let mut client_incoming = client.incoming_requests();

    let device = accept_ok(&mut server).await?;
    let rx = device.incoming();
    let dev_task = tokio::task::spawn_blocking(move || -> Result<(), TransportError> {
        // 1) Client -> device request.
        match rx.recv_timeout(GUARD) {
            Ok((Incoming::Request { id, payload, .. }, responder)) => {
                assert_eq!(payload, b"get:status");
                responder.respond(id, b"status:ok".to_vec())?;
            }
            other => {
                return Err(TransportError::Protocol(format!(
                    "expected Request, got {other:?}"
                )));
            }
        }
        // 2) Device -> client request (Acceptor owns even request ids).
        let reply = device.request(b"ask:time".to_vec(), Priority::Normal, GUARD)?;
        assert_eq!(reply, b"2026-12-26");
        device.close();
        Ok(())
    });

    let resp = tokio::time::timeout(
        GUARD,
        client.request(b"get:status".to_vec(), Priority::Normal),
    )
    .await??;
    assert_eq!(resp, b"status:ok");

    match tokio::time::timeout(GUARD, client_incoming.recv()).await? {
        Some((Incoming::Request { id, payload, .. }, responder)) => {
            assert_eq!(id % 2, 0, "acceptor request ids must be even");
            assert_eq!(payload, b"ask:time");
            responder.respond(id, b"2026-12-26".to_vec()).await?;
        }
        other => return Err(format!("expected Request from device, got {other:?}").into()),
    }

    dev_task.await??;
    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streamed_response_from_blocking_server() -> TestResult {
    let cfg = BlockingServerConfig::new("TEST", "1", Keypair::generate()?)?;
    let mut server = start_pushed_server(cfg, || NoAuth).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-stream")?;

    let device = accept_ok(&mut server).await?;
    let rx = device.incoming();
    let dev_task = tokio::task::spawn_blocking(move || -> Result<(), TransportError> {
        match rx.recv_timeout(GUARD) {
            Ok((Incoming::Request { id, payload, .. }, responder)) => {
                assert_eq!(payload, b"logs");
                responder.stream_item(id, b"line-1".to_vec())?;
                responder.stream_item(id, b"line-2".to_vec())?;
                responder.stream_item(id, b"line-3".to_vec())?;
                responder.stream_end(id, None)?;
            }
            other => {
                return Err(TransportError::Protocol(format!(
                    "expected Request, got {other:?}"
                )));
            }
        }
        // Wait until the client shuts down after draining the stream.
        assert!(rx.recv_timeout(GUARD).is_err());
        device.close();
        Ok(())
    });

    let mut stream = client.request_stream(b"logs".to_vec(), Priority::Stream);
    let mut got = Vec::new();
    while let Some(item) = tokio::time::timeout(GUARD, stream.next()).await? {
        got.push(item?);
    }
    assert_eq!(
        got,
        vec![b"line-1".to_vec(), b"line-2".to_vec(), b"line-3".to_vec()]
    );

    client.shutdown();
    dev_task.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_both_ways() -> TestResult {
    let cfg = BlockingServerConfig::new("TEST", "1", Keypair::generate()?)?;
    let mut server = start_pushed_server(cfg, || NoAuth).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-ev")?;
    let mut client_events = client.incoming_events();

    let device = accept_ok(&mut server).await?;
    let rx = device.incoming();
    let dev_task = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, TransportError> {
        device.send_event(b"telemetry:42".to_vec(), Priority::Normal)?;
        let got = match rx.recv_timeout(GUARD) {
            Ok((Incoming::Event { payload, .. }, _)) => payload,
            other => {
                return Err(TransportError::Protocol(format!(
                    "expected Event, got {other:?}"
                )));
            }
        };
        device.close();
        Ok(got)
    });

    wait_connected(&client).await?;
    client
        .send_event(b"client-note".to_vec(), Priority::Normal)
        .await?;

    let from_device = tokio::time::timeout(GUARD, client_events.recv())
        .await?
        .ok_or("client event channel closed")?;
    assert_eq!(from_device, b"telemetry:42");
    assert_eq!(dev_task.await??, b"client-note");

    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_rejection_fails_both_sides() -> TestResult {
    struct RejectAll;
    impl BlockingAcceptAuth for RejectAll {
        fn authenticate(
            &mut self,
            _peer_key: &PublicKey,
            _step: AuthStep,
            _payload: &[u8],
        ) -> AuthDecision {
            AuthDecision::Rejected {
                reason: b"denied".to_vec(),
            }
        }
    }

    let cfg = BlockingServerConfig::new("TEST", "1", Keypair::generate()?)?;
    let mut server = start_pushed_server(cfg, || RejectAll).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-reject")?;

    let server_res = tokio::time::timeout(GUARD, server.accepted.recv())
        .await?
        .ok_or("expected server accept outcome")?;
    assert_eq!(server_res.unwrap_err(), TransportError::Unauthorized);

    let mut state = client.state();
    tokio::time::timeout(GUARD, async {
        while !matches!(*state.borrow(), TransportState::Unauthorized) {
            state.changed().await?;
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;

    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_disconnect_ends_blocking_server_connection() -> TestResult {
    let cfg = BlockingServerConfig::new("TEST", "1", Keypair::generate()?)?;
    let mut server = start_pushed_server(cfg, || NoAuth).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-disc")?;

    let device = accept_ok(&mut server).await?;
    let rx = device.incoming();
    let dev_task = tokio::task::spawn_blocking(move || -> Result<(), TransportError> {
        // Incoming channel closes once the client disconnects and the I/O loop exits.
        assert!(rx.recv_timeout(GUARD).is_err());
        assert!(!device.is_open());
        Ok(())
    });

    wait_connected(&client).await?;
    client.shutdown();

    dev_task.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_device_side_returns_once_its_link_is_closed() -> TestResult {
    let cfg = BlockingServerConfig::new("TEST", "1", Keypair::generate()?)?;
    let mut server = start_pushed_server(cfg, || NoAuth).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-close")?;
    let device = accept_ok(&mut server).await?;
    wait_connected(&client).await?;
    assert!(format!("{device:?}").contains("BlockingConnection"));

    tokio::task::spawn_blocking(move || device.close()).await?;

    assert_eq!(server.sink_closes.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_clients_at_once() -> TestResult {
    let cfg = BlockingServerConfig::new("TEST", "1", Keypair::generate()?)?;
    let mut server = start_pushed_server(cfg, || NoAuth).await?;

    let client_a = connect_tokio_client(server.addr, server.key, "dev-a")?;
    let client_b = connect_tokio_client(server.addr, server.key, "dev-b")?;

    let dev_a = accept_ok(&mut server).await?;
    let dev_b = accept_ok(&mut server).await?;
    assert_ne!(dev_a.peer_key(), dev_b.peer_key());

    let echo = |conn: BlockingConnection| {
        let rx = conn.incoming();
        tokio::task::spawn_blocking(move || -> Result<(), TransportError> {
            match rx.recv_timeout(GUARD) {
                Ok((Incoming::Request { id, payload, .. }, responder)) => {
                    let mut out = b"echo:".to_vec();
                    out.extend_from_slice(&payload);
                    responder.respond(id, out)?;
                }
                other => {
                    return Err(TransportError::Protocol(format!(
                        "expected Request, got {other:?}"
                    )));
                }
            }
            assert!(rx.recv_timeout(GUARD).is_err());
            conn.close();
            Ok(())
        })
    };

    let task_a = echo(dev_a);
    let task_b = echo(dev_b);

    let (resp_a, resp_b) = tokio::join!(
        tokio::time::timeout(
            GUARD,
            client_a.request(b"from-a".to_vec(), Priority::Normal)
        ),
        tokio::time::timeout(
            GUARD,
            client_b.request(b"from-b".to_vec(), Priority::Normal)
        ),
    );
    assert_eq!(resp_a??, b"echo:from-a");
    assert_eq!(resp_b??, b"echo:from-b");

    client_a.shutdown();
    client_b.shutdown();
    task_a.await??;
    task_b.await??;
    Ok(())
}
