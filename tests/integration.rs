use parking_lot::Mutex;
use pv_link::auth::{AuthDecision, ClientAuth, ServerAuth};
use pv_link::client::{
    ConstantBackoff, Endpoint, EndpointId, EndpointKind, NetworkHint, ServerProfile,
};
use pv_link::crypto::{KeyStore, Keypair, MemoryKeyStore, PublicKey};
use pv_link::{
    ClientConfig, CloseReason, ConnectionEvent, ConnectionEventReceiver, Incoming, Priority,
    ServerConfig, ServerConnection, TransportClient, TransportError, TransportState,
};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

struct TestServerAuth {
    known: Mutex<HashSet<PublicKey>>,
    password_ok: bool,
    require_credentials: bool,
}

impl TestServerAuth {
    fn new(require_credentials: bool, password_ok: bool) -> Self {
        Self {
            known: Mutex::new(HashSet::new()),
            password_ok,
            require_credentials,
        }
    }
}

#[async_trait::async_trait]
impl ServerAuth for TestServerAuth {
    async fn on_hello(&self, peer_key: &PublicKey, _hello: &[u8]) -> AuthDecision {
        if self.known.lock().contains(peer_key) {
            AuthDecision::Accepted {
                payload: Vec::new(),
            }
        } else if self.require_credentials {
            AuthDecision::CredentialsRequired
        } else {
            AuthDecision::Accepted {
                payload: Vec::new(),
            }
        }
    }

    async fn on_credentials(&self, peer_key: &PublicKey, credentials: &[u8]) -> AuthDecision {
        if self.password_ok && credentials == b"user:pass" {
            self.known.lock().insert(*peer_key);
            AuthDecision::Accepted {
                payload: Vec::new(),
            }
        } else {
            AuthDecision::Rejected { reason: Vec::new() }
        }
    }
}

struct TestClientAuth {
    creds: Mutex<Option<Vec<u8>>>,
    credentials_calls: AtomicUsize,
}

impl TestClientAuth {
    fn new(creds: Option<Vec<u8>>) -> Self {
        Self {
            creds: Mutex::new(creds),
            credentials_calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl ClientAuth for TestClientAuth {
    async fn hello(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn credentials(&self) -> Option<Vec<u8>> {
        self.credentials_calls.fetch_add(1, Ordering::SeqCst);
        self.creds.lock().take()
    }

    async fn on_accepted(&self, _payload: &[u8]) {}

    async fn on_rejected(&self, _reason: &[u8]) {}
}

#[derive(Clone)]
struct ServerOpts {
    auth: Arc<dyn ServerAuth>,
    incoming_capacity: Option<usize>,
    heartbeat_interval: Option<Duration>,
    heartbeat_timeout: Option<Duration>,
    protocol_version: &'static str,
    ignore_incoming: bool,
    flow_window: Option<usize>,
    max_message_size: Option<usize>,
    #[cfg(feature = "insecure-plain")]
    insecure_plain: bool,
}

impl Default for ServerOpts {
    fn default() -> Self {
        Self {
            auth: Arc::new(pv_link::AcceptAll),
            incoming_capacity: None,
            heartbeat_interval: None,
            heartbeat_timeout: None,
            protocol_version: "1",
            ignore_incoming: false,
            flow_window: None,
            max_message_size: None,
            #[cfg(feature = "insecure-plain")]
            insecure_plain: false,
        }
    }
}

struct TestServer {
    addr: SocketAddr,
    key: PublicKey,
    #[allow(dead_code)]
    keypair: Keypair,
    accepted: Arc<AtomicUsize>,
    tcp_accepted: Arc<AtomicUsize>,
    cancels: mpsc::UnboundedReceiver<u32>,
    #[allow(dead_code)]
    handles: Arc<Mutex<Vec<pv_link::ConnectionHandle>>>,
    shutdown: CancellationToken,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start_server_internal(
    bind_addr: &str,
    keypair: Keypair,
    opts: ServerOpts,
) -> Result<TestServer, Box<dyn std::error::Error + Send + Sync>> {
    let bind: SocketAddr = bind_addr.parse()?;
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    socket.bind(bind)?;
    let listener = socket.listen(128)?;
    let addr = listener.local_addr()?;
    let key = keypair.public;
    let accepted = Arc::new(AtomicUsize::new(0));
    let tcp_accepted = Arc::new(AtomicUsize::new(0));
    let (cancels_tx, cancels_rx) = mpsc::unbounded_channel();
    let handles = Arc::new(Mutex::new(Vec::new()));
    let shutdown = CancellationToken::new();

    let mut config = ServerConfig::new("TEST", opts.protocol_version, keypair.clone())?;
    if let Some(ic) = opts.incoming_capacity {
        config.incoming_capacity = ic;
    }
    if let Some(fw) = opts.flow_window {
        config.flow_window = fw;
    }
    if let Some(max) = opts.max_message_size {
        config.max_message_size = max;
    }
    #[cfg(feature = "insecure-plain")]
    {
        config.insecure_plain = opts.insecure_plain;
    }
    if let Some(hi) = opts.heartbeat_interval {
        config.heartbeat_interval = hi;
    }
    if let Some(ht) = opts.heartbeat_timeout {
        config.heartbeat_timeout = ht;
    }
    let config = Arc::new(config);

    let accepted_clone = Arc::clone(&accepted);
    let tcp_accepted_clone = Arc::clone(&tcp_accepted);
    let handles_clone = Arc::clone(&handles);
    let shutdown_clone = shutdown.clone();
    let auth = opts.auth;
    let ignore_incoming = opts.ignore_incoming;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_clone.cancelled() => break,
                res = listener.accept() => {
                    let (tcp_stream, _) = match res {
                        Ok(conn) => conn,
                        Err(_) => break,
                    };
                    tcp_accepted_clone.fetch_add(1, Ordering::SeqCst);
                    let config_clone = Arc::clone(&config);
                    let auth_clone = Arc::clone(&auth);
                    let accepted_clone = Arc::clone(&accepted_clone);
                    let handles_clone = Arc::clone(&handles_clone);
                    let cancels_tx = cancels_tx.clone();

                    tokio::spawn(async move {
                        let ws = match tokio_tungstenite::accept_async(tcp_stream).await {
                            Ok(ws) => ws,
                            Err(e) => {
                                tracing::debug!("ws accept failed: {e}");
                                return;
                            }
                        };
                        let conn = match pv_link::accept(ws, config_clone, auth_clone).await {
                            Ok(c) => c,
                            Err(e) => {
                                tracing::debug!("transport accept failed: {e}");
                                return;
                            }
                        };
                        accepted_clone.fetch_add(1, Ordering::SeqCst);
                        handles_clone.lock().push(conn.handle.clone());

                        if ignore_incoming {
                            let _keep = conn.incoming;
                            std::future::pending::<()>().await;
                        } else {
                            run_session(conn, cancels_tx).await;
                        }
                    });
                }
            }
        }
    });

    Ok(TestServer {
        addr,
        key,
        keypair,
        accepted,
        tcp_accepted,
        cancels: cancels_rx,
        handles,
        shutdown,
    })
}

async fn run_session(mut conn: ServerConnection, cancels_tx: mpsc::UnboundedSender<u32>) {
    let handle = conn.handle;
    while let Some(incoming) = conn.incoming.recv().await {
        match incoming {
            Incoming::Request {
                id,
                priority: _,
                payload,
            } => {
                let handle = handle.clone();
                tokio::spawn(async move {
                    if payload == b"slow" {
                        tokio::time::sleep(Duration::from_millis(700)).await;
                        let _ = handle.respond(id, b"slow-done".to_vec()).await;
                    } else if let Some(rest) = payload.strip_prefix(b"stream:") {
                        if let Ok(s) = std::str::from_utf8(rest)
                            && let Ok(n) = s.parse::<usize>()
                        {
                            let item = vec![0u8; 1 << 20];
                            for _ in 0..n {
                                if handle.stream_item(id, item.clone()).await.is_err() {
                                    return;
                                }
                            }
                            let _ = handle.stream_end(id, None).await;
                        }
                    } else if let Some(rest) = payload.strip_prefix(b"stream-close:") {
                        // Items, then the connection closes without a stream end.
                        let n = std::str::from_utf8(rest)
                            .ok()
                            .and_then(|s| s.parse::<u8>().ok())
                            .unwrap_or(0);
                        for i in 0..n {
                            if handle.stream_item(id, vec![i; 16]).await.is_err() {
                                return;
                            }
                        }
                        handle.close(CloseReason::Normal);
                    } else if payload == b"close-replaced" {
                        let _ = handle.respond(id, b"ok".to_vec()).await;
                        handle.close(CloseReason::Replaced);
                    } else if payload == b"close" {
                        let _ = handle.respond(id, b"ok".to_vec()).await;
                        handle.close(CloseReason::Normal);
                    } else if payload == b"event" {
                        let _ = handle
                            .push_event(b"pushed".to_vec(), Priority::Normal)
                            .await;
                        let _ = handle.respond(id, b"ok".to_vec()).await;
                    } else {
                        let _ = handle.respond(id, payload).await;
                    }
                });
            }
            Incoming::Body { .. } | Incoming::BodyEnd { .. } | Incoming::Event { .. } => {}
            Incoming::Cancel { id } => {
                let _ = cancels_tx.send(id);
            }
        }
    }
}

async fn start_server(
    opts: ServerOpts,
) -> Result<TestServer, Box<dyn std::error::Error + Send + Sync>> {
    let keypair = Keypair::generate()?;
    start_server_internal("127.0.0.1:0", keypair, opts).await
}

async fn start_server_with_key(
    keypair: Keypair,
    opts: ServerOpts,
) -> Result<TestServer, Box<dyn std::error::Error + Send + Sync>> {
    start_server_internal("127.0.0.1:0", keypair, opts).await
}

async fn start_server_on_addr(
    addr: SocketAddr,
    keypair: Keypair,
    opts: ServerOpts,
) -> Result<TestServer, Box<dyn std::error::Error + Send + Sync>> {
    start_server_internal(&addr.to_string(), keypair, opts).await
}

fn default_client_config() -> Result<ClientConfig, TransportError> {
    let mut config = ClientConfig::new("TEST", "1")?;
    config.backoff = Arc::new(ConstantBackoff::new(Duration::from_millis(200)));
    config.request_timeout = Duration::from_secs(5);
    Ok(config)
}

fn make_profile(id: &str, addr: SocketAddr, server_key: Option<PublicKey>) -> ServerProfile {
    ServerProfile {
        id: id.into(),
        endpoints: vec![Endpoint {
            id: EndpointId::new("remote"),
            url: format!("ws://{addr}"),
            kind: EndpointKind::Remote,
            enabled: true,
        }],
        server_key,
        forced_endpoint: None,
    }
}

fn client_with(config: ClientConfig) -> TransportClient {
    TransportClient::new(
        config,
        Arc::new(TestClientAuth::new(None)),
        Arc::new(MemoryKeyStore::new()),
    )
}

/// Set the profile and wait until the client is online; the state receiver stays usable.
async fn online(
    client: &TransportClient,
    profile: ServerProfile,
) -> Result<watch::Receiver<TransportState>, Box<dyn std::error::Error + Send + Sync>> {
    let mut state = client.state();
    client.set_profile(profile)?;
    wait_state(&mut state, |s| s.is_online()).await?;
    Ok(state)
}

async fn wait_state(
    rx: &mut watch::Receiver<TransportState>,
    pred: impl Fn(&TransportState) -> bool,
) -> Result<TransportState, Box<dyn std::error::Error + Send + Sync>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        {
            let current = rx.borrow_and_update();
            if pred(&current) {
                return Ok(current.clone());
            }
        }
        loop {
            rx.changed().await?;
            let current = rx.borrow_and_update();
            if pred(&current) {
                return Ok(current.clone());
            }
        }
    })
    .await?
}

async fn wait_event(
    rx: &mut ConnectionEventReceiver,
    pred: impl Fn(&ConnectionEvent) -> bool,
) -> Result<ConnectionEvent, Box<dyn std::error::Error + Send + Sync>> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let event = rx.recv().await.ok_or("connection event stream ended")?;
            if pred(&event) {
                return Ok(event);
            }
        }
    })
    .await?
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn known_key_connects_without_password()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let auth = Arc::new(TestServerAuth::new(true, true));
    let server = start_server(ServerOpts {
        auth: auth.clone(),
        ..Default::default()
    })
    .await?;

    let key_store = Arc::new(MemoryKeyStore::new());
    let device_key = Keypair::generate()?;
    key_store.save_device_key("prof1", &device_key)?;
    auth.known.lock().insert(device_key.public);

    let client_auth = Arc::new(TestClientAuth::new(None));
    let config = default_client_config()?;
    let client = TransportClient::new(config, client_auth.clone(), key_store);

    let profile = make_profile("prof1", server.addr, Some(server.key));
    let mut state_rx = client.state();
    client.set_profile(profile)?;

    wait_state(&mut state_rx, |s| s.is_online()).await?;

    let resp = client.request(b"hello".to_vec(), Priority::Normal).await?;
    assert_eq!(resp, b"hello");
    assert_eq!(client_auth.credentials_calls.load(Ordering::SeqCst), 0);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_key_logs_in_once() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let auth = Arc::new(TestServerAuth::new(true, true));
    let server = start_server(ServerOpts {
        auth,
        ..Default::default()
    })
    .await?;

    let client_auth = Arc::new(TestClientAuth::new(Some(b"user:pass".to_vec())));
    let key_store = Arc::new(MemoryKeyStore::new());
    let config = default_client_config()?;
    let client = TransportClient::new(config, client_auth.clone(), key_store);

    let mut conn_events = client.connection_events();
    let profile = make_profile("prof2", server.addr, Some(server.key));
    client.set_profile(profile)?;

    wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::Established { .. })
    })
    .await?;

    let resp1 = client.request(b"echo1".to_vec(), Priority::Normal).await?;
    assert_eq!(resp1, b"echo1");

    let close_resp = client.request(b"close".to_vec(), Priority::Normal).await?;
    assert_eq!(close_resp, b"ok");

    wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::Established { .. })
    })
    .await?;

    let resp2 = client.request(b"echo2".to_vec(), Priority::Normal).await?;
    assert_eq!(resp2, b"echo2");
    assert_eq!(client_auth.credentials_calls.load(Ordering::SeqCst), 1);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_goes_unauthorized_without_retry_loop()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let auth = Arc::new(TestServerAuth::new(true, false));
    let server = start_server(ServerOpts {
        auth,
        ..Default::default()
    })
    .await?;

    let client_auth = Arc::new(TestClientAuth::new(Some(b"wrong:pass".to_vec())));
    let key_store = Arc::new(MemoryKeyStore::new());
    let config = default_client_config()?;
    let client = TransportClient::new(config, client_auth, key_store);

    let mut state_rx = client.state();
    let profile = make_profile("prof3", server.addr, Some(server.key));
    client.set_profile(profile)?;

    wait_state(&mut state_rx, |s| matches!(s, TransportState::Unauthorized)).await?;

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(client.current_state(), TransportState::Unauthorized);
    assert_eq!(server.accepted.load(Ordering::SeqCst), 0);
    assert_eq!(server.tcp_accepted.load(Ordering::SeqCst), 1);

    let start = Instant::now();
    let res = client.request(b"test".to_vec(), Priority::Normal).await;
    assert!(matches!(res, Err(TransportError::Unauthorized)));
    assert!(start.elapsed() < Duration::from_millis(500));

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn version_mismatch_is_terminal() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts {
        protocol_version: "1",
        ..Default::default()
    })
    .await?;

    let mut config = ClientConfig::new("TEST", "2")?;
    config.backoff = Arc::new(ConstantBackoff::new(Duration::from_millis(200)));
    config.request_timeout = Duration::from_secs(5);

    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let mut state_rx = client.state();
    let profile = make_profile("prof4", server.addr, Some(server.key));
    client.set_profile(profile)?;

    let state = wait_state(&mut state_rx, |s| {
        matches!(s, TransportState::VersionMismatch { .. })
    })
    .await?;
    assert!(
        matches!(state, TransportState::VersionMismatch { ref client, ref server } if client == "2" && server == "1")
    );

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(matches!(
        client.current_state(),
        TransportState::VersionMismatch { .. }
    ));
    assert_eq!(server.tcp_accepted.load(Ordering::SeqCst), 1);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_key_mismatch_is_terminal() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts::default()).await?;

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let wrong_key = Keypair::generate()?.public;
    let profile = make_profile("prof5", server.addr, Some(wrong_key));
    let mut state_rx = client.state();
    client.set_profile(profile)?;

    wait_state(&mut state_rx, |s| {
        matches!(s, TransportState::ServerKeyMismatch { .. })
    })
    .await?;

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(matches!(
        client.current_state(),
        TransportState::ServerKeyMismatch { .. }
    ));
    assert_eq!(server.tcp_accepted.load(Ordering::SeqCst), 1);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tofu_emits_server_key_learned() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts::default()).await?;

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let mut conn_events = client.connection_events();
    let profile = make_profile("prof6", server.addr, None);
    client.set_profile(profile)?;

    let ev = wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::ServerKeyLearned { .. })
    })
    .await?;
    if let ConnectionEvent::ServerKeyLearned {
        public_key,
        fingerprint,
    } = ev
    {
        assert_eq!(public_key, server.key);
        assert_eq!(fingerprint, server.key.fingerprint());
    } else {
        return Err("expected ServerKeyLearned event".into());
    }

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_waits_for_connection_while_reconnecting()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    drop(listener);

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = Arc::new(TransportClient::new(config, client_auth, key_store));

    let profile = make_profile("prof7", addr, None);
    client.set_profile(profile)?;

    let client_clone = Arc::clone(&client);
    let req_task =
        tokio::spawn(async move { client_clone.request(b"hi".to_vec(), Priority::Normal).await });

    tokio::time::sleep(Duration::from_secs(1)).await;
    let _server = start_server_on_addr(addr, Keypair::generate()?, ServerOpts::default()).await?;

    let resp = tokio::time::timeout(Duration::from_secs(5), req_task).await???;
    assert_eq!(resp, b"hi");

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bulk_stream_does_not_block_normal() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    let server = start_server(ServerOpts::default()).await?;

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = Arc::new(TransportClient::new(config, client_auth, key_store));

    let mut state_rx = client.state();
    let mut events = client.incoming_events();
    let profile = make_profile("prof8", server.addr, Some(server.key));
    client.set_profile(profile)?;

    wait_state(&mut state_rx, |s| s.is_online()).await?;

    let mut stream = client.request_stream(b"stream:20".to_vec(), Priority::Bulk);
    let (first_tx, first_rx) = tokio::sync::oneshot::channel();
    let received = Arc::new(AtomicUsize::new(0));
    let received_task = Arc::clone(&received);
    let stream_task = tokio::spawn(async move {
        let mut count = 0;
        let mut first_tx = Some(first_tx);
        while let Some(item_res) = stream.next().await {
            let item = item_res?;
            assert_eq!(item.len(), 1 << 20);
            drop(item);
            count += 1;
            received_task.store(count, Ordering::SeqCst);
            if let Some(tx) = first_tx.take() {
                let _ = tx.send(());
            }
        }
        Ok::<usize, Box<dyn std::error::Error + Send + Sync>>(count)
    });

    tokio::time::timeout(Duration::from_secs(5), first_rx).await??;

    for i in 0..5 {
        let payload = format!("echo-{i}").into_bytes();
        let resp = client.request(payload.clone(), Priority::Normal).await?;
        assert_eq!(resp, payload);
    }

    assert!(
        !stream_task.is_finished(),
        "bulk stream finished before echo replies"
    );
    let seen = received.load(Ordering::SeqCst);
    assert!(
        seen < 20,
        "expected bulk stream still running, got {seen}/20 items"
    );

    let resp = client.request(b"event".to_vec(), Priority::Normal).await?;
    assert_eq!(resp, b"ok");
    let pushed = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await?
        .ok_or("event stream closed")?;
    assert_eq!(pushed, b"pushed");

    // A guard against a stall, not a speed check: unoptimized crypto moves about 1 MiB/s.
    let count = tokio::time::timeout(Duration::from_secs(120), stream_task).await???;
    assert_eq!(count, 20);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tiny_flow_window_still_completes_stream()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // A 1-byte window allows one chunk in flight at a time: every chunk waits for its ack.
    let server = start_server(ServerOpts {
        flow_window: Some(1),
        ..Default::default()
    })
    .await?;

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let mut state_rx = client.state();
    let profile = make_profile("prof15", server.addr, Some(server.key));
    client.set_profile(profile)?;
    wait_state(&mut state_rx, |s| s.is_online()).await?;

    let mut stream = client.request_stream(b"stream:2".to_vec(), Priority::Stream);
    let mut count = 0;
    while let Some(item) = tokio::time::timeout(Duration::from_secs(10), stream.next()).await? {
        assert_eq!(item?.len(), 1 << 20);
        count += 1;
    }
    assert_eq!(count, 2);

    // Normal traffic is not flow controlled and keeps working.
    let resp = client.request(b"echo".to_vec(), Priority::Normal).await?;
    assert_eq!(resp, b"echo");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_stream_sends_cancel() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut server = start_server(ServerOpts::default()).await?;

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let mut state_rx = client.state();
    let profile = make_profile("prof9", server.addr, Some(server.key));
    client.set_profile(profile)?;

    wait_state(&mut state_rx, |s| s.is_online()).await?;

    let mut stream = client.request_stream(b"stream:100".to_vec(), Priority::Bulk);
    let item = stream.next().await.ok_or("expected stream item")??;
    assert_eq!(item.len(), 1 << 20);

    drop(stream);

    let cancel_id = tokio::time::timeout(Duration::from_secs(2), server.cancels.recv())
        .await?
        .ok_or("cancel channel closed")?;
    assert!(cancel_id > 0);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_timeout_sends_cancel() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut server = start_server(ServerOpts::default()).await?;

    let mut config = default_client_config()?;
    config.request_timeout = Duration::from_millis(300);

    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let mut state_rx = client.state();
    let profile = make_profile("prof10", server.addr, Some(server.key));
    client.set_profile(profile)?;

    wait_state(&mut state_rx, |s| s.is_online()).await?;

    let res = client.request(b"slow".to_vec(), Priority::Normal).await;
    assert!(matches!(res, Err(TransportError::RequestTimeout)));

    let cancel_id = tokio::time::timeout(Duration::from_secs(2), server.cancels.recv())
        .await?
        .ok_or("cancel channel closed")?;
    assert!(cancel_id > 0);

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_after_server_close() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts::default()).await?;

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let mut conn_events = client.connection_events();
    let profile = make_profile("prof11", server.addr, Some(server.key));
    client.set_profile(profile)?;

    let ev1 = wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::Established { .. })
    })
    .await?;
    let first_id = match ev1 {
        ConnectionEvent::Established { connection_id, .. } => connection_id,
        _ => return Err("expected Established event".into()),
    };

    let close_resp = client.request(b"close".to_vec(), Priority::Normal).await?;
    assert_eq!(close_resp, b"ok");

    let lost = wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::Lost { .. })
    })
    .await?;
    if let ConnectionEvent::Lost { connection_id, .. } = lost {
        assert_eq!(connection_id, first_id);
    } else {
        return Err("expected Lost event".into());
    }

    let est = wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::Established { .. })
    })
    .await?;
    if let ConnectionEvent::Established { resumed_from, .. } = est {
        assert_eq!(resumed_from, Some(first_id));
    } else {
        return Err("expected Established event".into());
    }

    let echo_resp = client
        .request(b"after_close".to_vec(), Priority::Normal)
        .await?;
    assert_eq!(echo_resp, b"after_close");

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seamless_switch_to_local() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let keypair = Keypair::generate()?;
    let server_a = start_server_with_key(keypair.clone(), ServerOpts::default()).await?;
    let server_b = start_server_with_key(keypair.clone(), ServerOpts::default()).await?;

    let ep_remote = Endpoint {
        id: EndpointId::new("remote"),
        url: format!("ws://{}", server_a.addr),
        kind: EndpointKind::Remote,
        enabled: true,
    };
    let ep_lan = Endpoint {
        id: EndpointId::new("lan"),
        url: format!("ws://{}", server_b.addr),
        kind: EndpointKind::Local {
            ssids: vec!["Home".into()],
        },
        enabled: true,
    };
    let profile = ServerProfile {
        id: "prof_switch".into(),
        endpoints: vec![ep_remote, ep_lan],
        server_key: Some(keypair.public),
        forced_endpoint: None,
    };

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = Arc::new(TransportClient::new(config, client_auth, key_store));

    let mut conn_events = client.connection_events();
    let mut state_rx = client.state();

    client.network_changed(NetworkHint::Cellular);
    client.set_profile(profile)?;

    wait_state(
        &mut state_rx,
        |s| matches!(s, TransportState::Online { endpoint, .. } if endpoint.0 == "remote"),
    )
    .await?;

    let first_est = wait_event(
        &mut conn_events,
        |e| matches!(e, ConnectionEvent::Established { endpoint, .. } if endpoint.0 == "remote"),
    )
    .await?;
    let first_id = match first_est {
        ConnectionEvent::Established { connection_id, .. } => connection_id,
        _ => return Err("expected Established event".into()),
    };

    let client_clone = Arc::clone(&client);
    let slow_task = tokio::spawn(async move {
        client_clone
            .request(b"slow".to_vec(), Priority::Normal)
            .await
    });

    tokio::time::sleep(Duration::from_millis(100)).await;
    client.network_changed(NetworkHint::Wifi {
        ssid: Some("Home".into()),
    });

    wait_state(
        &mut state_rx,
        |s| matches!(s, TransportState::Online { endpoint, .. } if endpoint.0 == "lan"),
    )
    .await?;

    let lan_est = wait_event(
        &mut conn_events,
        |e| matches!(e, ConnectionEvent::Established { endpoint, .. } if endpoint.0 == "lan"),
    )
    .await?;
    if let ConnectionEvent::Established { resumed_from, .. } = lan_est {
        assert_eq!(resumed_from, Some(first_id));
    } else {
        return Err("expected Established event for lan".into());
    }

    let slow_resp = tokio::time::timeout(Duration::from_secs(5), slow_task).await???;
    assert_eq!(slow_resp, b"slow-done");

    let echo_resp = client
        .request(b"new-echo".to_vec(), Priority::Normal)
        .await?;
    assert_eq!(echo_resp, b"new-echo");

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeat_timeout_detects_dead_connection()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts {
        incoming_capacity: Some(1),
        heartbeat_interval: Some(Duration::from_secs(60)),
        ignore_incoming: true,
        ..Default::default()
    })
    .await?;

    let mut config = default_client_config()?;
    config.heartbeat_interval = Duration::from_millis(200);
    config.heartbeat_timeout = Duration::from_millis(300);

    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let mut conn_events = client.connection_events();
    let profile = make_profile("prof13", server.addr, Some(server.key));
    client.set_profile(profile)?;

    wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::Established { .. })
    })
    .await?;

    for _ in 0..5 {
        let _ = client
            .send_event(b"ping-flood".to_vec(), Priority::Normal)
            .await;
    }

    let lost = tokio::time::timeout(Duration::from_secs(3), async {
        wait_event(&mut conn_events, |e| {
            matches!(e, ConnectionEvent::Lost { .. })
        })
        .await
    })
    .await??;
    assert!(matches!(lost, ConnectionEvent::Lost { .. }));

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_replaced_reports_reason() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts::default()).await?;

    let config = default_client_config()?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let key_store = Arc::new(MemoryKeyStore::new());
    let client = TransportClient::new(config, client_auth, key_store);

    let mut conn_events = client.connection_events();
    let profile = make_profile("prof14", server.addr, Some(server.key));
    client.set_profile(profile)?;

    wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::Established { .. })
    })
    .await?;

    let resp = client
        .request(b"close-replaced".to_vec(), Priority::Normal)
        .await?;
    assert_eq!(resp, b"ok");

    let lost = wait_event(&mut conn_events, |e| {
        matches!(e, ConnectionEvent::Lost { .. })
    })
    .await?;
    if let ConnectionEvent::Lost { reason, .. } = lost {
        assert_eq!(reason, Some(CloseReason::Replaced));
    } else {
        return Err("expected Lost event".into());
    }

    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broken_stream_is_not_reported_as_complete()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts::default()).await?;

    // A one-item buffer is full when the connection drops.
    let mut config = default_client_config()?;
    config.event_capacity = 1;
    let client = client_with(config);
    let mut state_rx = client.state();
    client.set_profile(make_profile("prof_broken", server.addr, Some(server.key)))?;
    wait_state(&mut state_rx, |s| s.is_online()).await?;

    let mut stream = client.request_stream(b"stream-close:3".to_vec(), Priority::Normal);
    let mut items = 0;
    let outcome = loop {
        match tokio::time::timeout(Duration::from_secs(5), stream.next()).await? {
            Some(Ok(_)) => {
                items += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Some(Err(e)) => break Some(e),
            None => break None,
        }
    };
    assert_eq!(items, 3);
    assert_eq!(outcome, Some(TransportError::ConnectionLost));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn returns_to_local_endpoint_without_network_change()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let keypair = Keypair::generate()?;
    let remote = start_server_with_key(keypair.clone(), ServerOpts::default()).await?;
    // Reserve an address for the local server, which is down at first.
    let lan_addr = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;

    let profile = ServerProfile {
        id: "prof_upgrade".into(),
        endpoints: vec![
            Endpoint {
                id: EndpointId::new("remote"),
                url: format!("ws://{}", remote.addr),
                kind: EndpointKind::Remote,
                enabled: true,
            },
            Endpoint {
                id: EndpointId::new("lan"),
                url: format!("ws://{lan_addr}"),
                kind: EndpointKind::Local {
                    ssids: vec!["Home".into()],
                },
                enabled: true,
            },
        ],
        server_key: Some(keypair.public),
        forced_endpoint: None,
    };

    let mut config = default_client_config()?;
    config.upgrade_interval = Duration::from_millis(300);
    let client = client_with(config);
    let mut state_rx = client.state();
    client.network_changed(NetworkHint::Wifi {
        ssid: Some("Home".into()),
    });
    client.set_profile(profile)?;
    wait_state(
        &mut state_rx,
        |s| matches!(s, TransportState::Online { endpoint, .. } if endpoint.0 == "remote"),
    )
    .await?;

    let _lan = start_server_on_addr(lan_addr, keypair, ServerOpts::default()).await?;
    wait_state(
        &mut state_rx,
        |s| matches!(s, TransportState::Online { endpoint, .. } if endpoint.0 == "lan"),
    )
    .await?;
    let resp = client.request(b"echo".to_vec(), Priority::Normal).await?;
    assert_eq!(resp, b"echo");
    Ok(())
}

fn endpoint(id: &str, addr: SocketAddr) -> Endpoint {
    Endpoint {
        id: EndpointId::new(id),
        url: format!("ws://{addr}"),
        kind: EndpointKind::Remote,
        enabled: true,
    }
}

fn online_on(id: &'static str) -> impl Fn(&TransportState) -> bool {
    move |s| matches!(s, TransportState::Online { endpoint, .. } if endpoint.0 == id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forcing_an_endpoint_moves_the_connection_there()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let keypair = Keypair::generate()?;
    let a = start_server_with_key(keypair.clone(), ServerOpts::default()).await?;
    let b = start_server_with_key(keypair, ServerOpts::default()).await?;
    let client = client_with(default_client_config()?);
    let mut state = client.state();
    client.set_profile(ServerProfile {
        id: "force".into(),
        endpoints: vec![endpoint("a", a.addr), endpoint("b", b.addr)],
        server_key: Some(a.key),
        forced_endpoint: None,
    })?;
    wait_state(&mut state, online_on("a")).await?;

    client.force_endpoint(Some(EndpointId::new("b")));
    wait_state(&mut state, online_on("b")).await?;
    assert_eq!(
        client.request(b"on-b".to_vec(), Priority::Normal).await?,
        b"on-b"
    );

    client.force_endpoint(Some(EndpointId::new("a")));
    wait_state(&mut state, online_on("a")).await?;
    assert_eq!(
        client.request(b"on-a".to_vec(), Priority::Normal).await?,
        b"on-a"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_now_skips_the_backoff() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let addr = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let keypair = Keypair::generate()?;
    let mut config = default_client_config()?;
    config.backoff = Arc::new(ConstantBackoff::new(Duration::from_secs(60)));
    let client = client_with(config);
    let mut state = client.state();
    client.set_profile(make_profile("now", addr, Some(keypair.public)))?;
    wait_state(&mut state, |s| {
        matches!(s, TransportState::Reconnecting { .. })
    })
    .await?;

    let _server = start_server_on_addr(addr, keypair, ServerOpts::default()).await?;
    client.reconnect_now();
    wait_state(&mut state, |s| s.is_online()).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provided_credentials_leave_unauthorized()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts {
        auth: Arc::new(TestServerAuth::new(true, true)),
        ..Default::default()
    })
    .await?;
    let client_auth = Arc::new(TestClientAuth::new(None));
    let client = TransportClient::new(
        default_client_config()?,
        client_auth.clone(),
        Arc::new(MemoryKeyStore::new()),
    );
    let mut state = client.state();
    client.set_profile(make_profile("creds", server.addr, Some(server.key)))?;
    wait_state(&mut state, |s| *s == TransportState::Unauthorized).await?;

    *client_auth.creds.lock() = Some(b"user:pass".to_vec());
    client.provide_credentials();
    wait_state(&mut state, |s| s.is_online()).await?;
    assert_eq!(
        client.request(b"in".to_vec(), Priority::Normal).await?,
        b"in"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_over_the_server_limit_is_refused_as_too_large()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts {
        max_message_size: Some(1024),
        ..Default::default()
    })
    .await?;
    let client = client_with(default_client_config()?);
    online(&client, make_profile("big", server.addr, Some(server.key))).await?;

    let refused = client.request(vec![7; 4096], Priority::Normal).await;
    assert!(
        matches!(refused, Err(TransportError::MessageTooLarge { .. })),
        "{refused:?}"
    );
    assert_eq!(
        client.request(b"small".to_vec(), Priority::Normal).await?,
        b"small"
    );
    Ok(())
}

#[cfg(feature = "insecure-plain")]
fn plain_client() -> Result<TransportClient, TransportError> {
    let mut config = default_client_config()?;
    config.insecure_plain = true;
    Ok(client_with(config))
}

#[cfg(feature = "insecure-plain")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_plain_test_channel_skips_noise_on_both_sides()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let plain = start_server(ServerOpts {
        insecure_plain: true,
        ..Default::default()
    })
    .await?;
    let client = plain_client()?;
    online(&client, make_profile("plain", plain.addr, Some(plain.key))).await?;
    assert_eq!(
        client.request(b"plain".to_vec(), Priority::Normal).await?,
        b"plain"
    );

    // A plain client cannot complete the Noise handshake a normal server expects.
    let noise = start_server(ServerOpts::default()).await?;
    let client = plain_client()?;
    let mut state = client.state();
    client.set_profile(make_profile("noise", noise.addr, Some(noise.key)))?;
    wait_state(&mut state, |s| {
        matches!(s, TransportState::Reconnecting { .. })
    })
    .await?;
    assert!(!client.current_state().is_online());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_item_over_the_client_limit_ends_the_stream_as_too_large()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts::default()).await?;
    let mut config = default_client_config()?;
    config.max_message_size = 64 * 1024;
    let client = client_with(config);
    online(
        &client,
        make_profile("limit", server.addr, Some(server.key)),
    )
    .await?;

    // The server streams one 1 MiB item.
    let mut stream = client.request_stream(b"stream:1".to_vec(), Priority::Stream);
    let first = tokio::time::timeout(Duration::from_secs(5), stream.next()).await?;
    assert!(
        matches!(
            first,
            Some(Err(TransportError::MessageTooLarge { max: 65536 }))
        ),
        "{first:?}"
    );
    assert_eq!(
        client.request(b"after".to_vec(), Priority::Normal).await?,
        b"after"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_without_a_key_keeps_the_pinned_one()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = start_server(ServerOpts::default()).await?;
    let addr = server.addr;
    let client = client_with(default_client_config()?);
    let mut state = online(&client, make_profile("pin", addr, Some(server.key))).await?;
    client.set_profile(make_profile("pin", addr, None))?;
    assert!(client.current_state().is_online());

    // The same address now answers with another key: the pinned key must catch it.
    // Stopping a test server only stops it accepting, so the impostor takes the address
    // first and the old session is closed after.
    drop(server);
    let mut impostor = None;
    for _ in 0..50 {
        match start_server_on_addr(addr, Keypair::generate()?, ServerOpts::default()).await {
            Ok(started) => {
                impostor = Some(started);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let _impostor = impostor.ok_or("the old listener kept the address")?;
    assert_eq!(
        client.request(b"close".to_vec(), Priority::Normal).await?,
        b"ok"
    );
    wait_state(&mut state, |s| {
        matches!(s, TransportState::ServerKeyMismatch { .. })
    })
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Symmetric directions and bidirectional streams
// ---------------------------------------------------------------------------

struct RawServer {
    addr: SocketAddr,
    key: PublicKey,
    connections: mpsc::Receiver<ServerConnection>,
    shutdown: CancellationToken,
}

impl Drop for RawServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start_raw_server(
    opts: ServerOpts,
) -> Result<RawServer, Box<dyn std::error::Error + Send + Sync>> {
    let keypair = Keypair::generate()?;
    let key = keypair.public;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut config = ServerConfig::new("TEST", opts.protocol_version, keypair)?;
    if let Some(max) = opts.max_message_size {
        config.max_message_size = max;
    }
    let config = Arc::new(config);
    let auth = opts.auth;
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
                        if let Ok(conn) = pv_link::accept(ws, config, auth).await {
                            let _ = tx.send(conn).await;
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

async fn connect_raw(
    opts: ServerOpts,
    client_config: ClientConfig,
) -> Result<(RawServer, ServerConnection, TransportClient), Box<dyn std::error::Error + Send + Sync>>
{
    let mut server = start_raw_server(opts).await?;
    let client = client_with(client_config);
    online(&client, make_profile("sym", server.addr, Some(server.key))).await?;
    let conn = tokio::time::timeout(Duration::from_secs(5), server.connections.recv())
        .await?
        .ok_or("server did not accept connection")?;
    Ok((server, conn, client))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_sends_request_to_client_and_gets_response()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_server, conn, client) =
        connect_raw(ServerOpts::default(), default_client_config()?).await?;
    let mut client_incoming = client.incoming_requests();

    let handler = tokio::spawn(async move {
        let Some((Incoming::Request { id, payload, .. }, responder)) = client_incoming.recv().await
        else {
            return Err("expected server request".into());
        };
        assert_eq!(id % 2, 0, "server request id must be even");
        let mut reply = b"ack:".to_vec();
        reply.extend_from_slice(&payload);
        responder.respond(id, reply).await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        conn.handle
            .request(b"ping-device".to_vec(), Priority::Normal),
    )
    .await??;
    assert_eq!(resp, b"ack:ping-device");
    handler.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_requests_stream_from_client() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
{
    let (_server, conn, client) =
        connect_raw(ServerOpts::default(), default_client_config()?).await?;
    let mut client_incoming = client.incoming_requests();

    let handler = tokio::spawn(async move {
        let Some((Incoming::Request { id, payload, .. }, responder)) = client_incoming.recv().await
        else {
            return Err("expected stream request".into());
        };
        assert_eq!(payload, b"logs");
        for i in 0u8..4 {
            responder.stream_item(id, vec![i; 32]).await?;
        }
        responder.stream_end(id, None).await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let mut stream = conn
        .handle
        .request_stream(b"logs".to_vec(), Priority::Stream);
    let mut items = Vec::new();
    while let Some(item) = tokio::time::timeout(Duration::from_secs(5), stream.next()).await? {
        items.push(item?);
    }
    assert_eq!(items.len(), 4);
    for (i, item) in items.iter().enumerate() {
        assert_eq!(item, &vec![i as u8; 32]);
    }
    handler.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_request_with_body_delivers_items_and_end_to_server()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_server, mut conn, client) =
        connect_raw(ServerOpts::default(), default_client_config()?).await?;

    let server_task = tokio::spawn(async move {
        let Some(Incoming::Request { id, payload, .. }) = conn.incoming.recv().await else {
            return Err("expected Request".into());
        };
        assert_eq!(payload, b"upload");
        assert_eq!(id % 2, 1, "client request id must be odd");

        let mut received = Vec::new();
        for _ in 0..5 {
            match conn.incoming.recv().await {
                Some(Incoming::Body {
                    id: body_id,
                    payload,
                }) => {
                    assert_eq!(body_id, id);
                    received.push(payload);
                }
                other => return Err(format!("expected Body, got {other:?}").into()),
            }
        }
        match conn.incoming.recv().await {
            Some(Incoming::BodyEnd {
                id: end_id,
                error: None,
            }) => assert_eq!(end_id, id),
            other => return Err(format!("expected BodyEnd(None), got {other:?}").into()),
        }
        let summary = format!("got:{}", received.len()).into_bytes();
        conn.handle.respond(id, summary).await?;
        Ok::<Vec<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>>(received)
    });

    let items: Vec<Vec<u8>> = (0u8..5).map(|i| vec![i; 16]).collect();
    let body = futures_util::stream::iter(items.clone());
    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        client.request_with_body(b"upload".to_vec(), Priority::Stream, body),
    )
    .await??;
    assert_eq!(resp, b"got:5");
    let received = tokio::time::timeout(Duration::from_secs(5), server_task).await???;
    assert_eq!(received, items);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_request_with_body_delivers_items_and_end_to_client()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_server, conn, client) =
        connect_raw(ServerOpts::default(), default_client_config()?).await?;
    let mut client_incoming = client.incoming_requests();

    let client_task = tokio::spawn(async move {
        let Some((Incoming::Request { id, payload, .. }, responder)) = client_incoming.recv().await
        else {
            return Err("expected Request".into());
        };
        assert_eq!(payload, b"firmware");
        assert_eq!(id % 2, 0, "server request id must be even");

        let mut received = Vec::new();
        for _ in 0..5 {
            match client_incoming.recv().await {
                Some((
                    Incoming::Body {
                        id: body_id,
                        payload,
                    },
                    _,
                )) => {
                    assert_eq!(body_id, id);
                    received.push(payload);
                }
                other => return Err(format!("expected Body, got {other:?}").into()),
            }
        }
        match client_incoming.recv().await {
            Some((
                Incoming::BodyEnd {
                    id: end_id,
                    error: None,
                },
                _,
            )) => assert_eq!(end_id, id),
            other => return Err(format!("expected BodyEnd(None), got {other:?}").into()),
        }
        responder.respond(id, b"flashed".to_vec()).await?;
        Ok::<Vec<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>>(received)
    });

    let items: Vec<Vec<u8>> = (10u8..15).map(|i| vec![i; 24]).collect();
    let body = futures_util::stream::iter(items.clone());
    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        conn.handle
            .request_with_body(b"firmware".to_vec(), Priority::Bulk, body),
    )
    .await??;
    assert_eq!(resp, b"flashed");
    let received = tokio::time::timeout(Duration::from_secs(5), client_task).await???;
    assert_eq!(received, items);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_answer_stops_pulling_request_body()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_server, mut conn, client) =
        connect_raw(ServerOpts::default(), default_client_config()?).await?;

    let server_task = tokio::spawn(async move {
        let Some(Incoming::Request { id, .. }) = conn.incoming.recv().await else {
            return Err("expected Request".into());
        };
        // Read the first item, then answer immediately before the rest of the body.
        let Some(Incoming::Body { id: body_id, .. }) = conn.incoming.recv().await else {
            return Err("expected first Body".into());
        };
        assert_eq!(body_id, id);
        conn.handle.respond(id, b"rejected-early".to_vec()).await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let pulled = Arc::new(AtomicUsize::new(0));
    let pulled_stream = Arc::clone(&pulled);
    let gate = Arc::new(tokio::sync::Notify::new());
    let gate_stream = Arc::clone(&gate);
    let body = Box::pin(futures_util::stream::unfold(0usize, move |idx| {
        let pulled = Arc::clone(&pulled_stream);
        let gate = Arc::clone(&gate_stream);
        async move {
            if idx >= 10 {
                return None;
            }
            if idx >= 1 {
                // Wait for the gate; the early response must stop polling before this fires.
                gate.notified().await;
            }
            pulled.fetch_add(1, Ordering::SeqCst);
            Some((vec![idx as u8; 8], idx + 1))
        }
    }));

    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        client.request_with_body(b"early".to_vec(), Priority::Normal, body),
    )
    .await??;
    assert_eq!(resp, b"rejected-early");
    assert_eq!(pulled.load(Ordering::SeqCst), 1);
    server_task.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_work_in_both_directions() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_server, mut conn, client) =
        connect_raw(ServerOpts::default(), default_client_config()?).await?;
    let mut client_events = client.incoming_events();

    client
        .send_event(b"from-client".to_vec(), Priority::Normal)
        .await?;
    conn.handle
        .send_event(b"from-server".to_vec(), Priority::Normal)
        .await?;

    let server_got = tokio::time::timeout(Duration::from_secs(5), conn.incoming.recv())
        .await?
        .ok_or("server incoming closed")?;
    assert_eq!(
        server_got,
        Incoming::Event {
            priority: Priority::Normal,
            payload: b"from-client".to_vec(),
        }
    );

    let client_got = tokio::time::timeout(Duration::from_secs(5), client_events.recv())
        .await?
        .ok_or("client events closed")?;
    assert_eq!(client_got, b"from-server");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_requests_both_ways_do_not_mix_answers()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (_server, mut conn, client) =
        connect_raw(ServerOpts::default(), default_client_config()?).await?;
    let client = Arc::new(client);
    let mut client_incoming = client.incoming_requests();
    let server_handle = conn.handle.clone();

    let server_responder = tokio::spawn(async move {
        let mut seen = 0usize;
        while let Some(inc) = conn.incoming.recv().await {
            if let Incoming::Request { id, payload, .. } = inc {
                assert_eq!(id % 2, 1, "client id must be odd");
                seen += 1;
                let handle = conn.handle.clone();
                tokio::spawn(async move {
                    let mut reply = b"srv:".to_vec();
                    reply.extend_from_slice(&payload);
                    let _ = handle.respond(id, reply).await;
                });
                if seen == 20 {
                    break;
                }
            }
        }
        (seen, conn.incoming)
    });

    let client_responder = tokio::spawn(async move {
        let mut seen = 0usize;
        while let Some((inc, responder)) = client_incoming.recv().await {
            if let Incoming::Request { id, payload, .. } = inc {
                assert_eq!(id % 2, 0, "server id must be even");
                seen += 1;
                tokio::spawn(async move {
                    let mut reply = b"cli:".to_vec();
                    reply.extend_from_slice(&payload);
                    let _ = responder.respond(id, reply).await;
                });
                if seen == 20 {
                    break;
                }
            }
        }
        seen
    });

    let mut client_calls = Vec::new();
    let mut server_calls = Vec::new();
    for i in 0..20 {
        let c = Arc::clone(&client);
        client_calls.push(tokio::spawn(async move {
            let req = format!("c-{i}").into_bytes();
            let resp = c.request(req, Priority::Normal).await?;
            assert_eq!(resp, format!("srv:c-{i}").into_bytes());
            Ok::<(), TransportError>(())
        }));
        let h = server_handle.clone();
        server_calls.push(tokio::spawn(async move {
            let req = format!("s-{i}").into_bytes();
            let resp = h.request(req, Priority::Normal).await?;
            assert_eq!(resp, format!("cli:s-{i}").into_bytes());
            Ok::<(), TransportError>(())
        }));
    }

    for task in client_calls {
        tokio::time::timeout(Duration::from_secs(10), task).await???;
    }
    for task in server_calls {
        tokio::time::timeout(Duration::from_secs(10), task).await???;
    }
    let (server_seen, _keep_incoming) =
        tokio::time::timeout(Duration::from_secs(5), server_responder).await??;
    assert_eq!(server_seen, 20);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), client_responder).await??,
        20
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_server_request_is_refused_by_client_as_too_large()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut client_config = default_client_config()?;
    client_config.max_message_size = 1024;
    let (_server, conn, client) = connect_raw(ServerOpts::default(), client_config).await?;
    let mut client_incoming = client.incoming_requests();

    // Oversized server request must be rejected as MessageTooLarge without closing the connection.
    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        conn.handle.request(vec![9; 4096], Priority::Normal),
    )
    .await?;
    assert!(
        matches!(refused, Err(TransportError::MessageTooLarge { .. })),
        "{refused:?}"
    );

    // A subsequent small request still works.
    let responder_task = tokio::spawn(async move {
        let Some((Incoming::Request { id, payload, .. }, responder)) = client_incoming.recv().await
        else {
            return Err("expected small request".into());
        };
        responder.respond(id, payload).await?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });
    let ok = tokio::time::timeout(
        Duration::from_secs(5),
        conn.handle.request(b"ok".to_vec(), Priority::Normal),
    )
    .await??;
    assert_eq!(ok, b"ok");
    responder_task.await??;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_nobody_reads_are_refused_without_holding_up_answers()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut config = default_client_config()?;
    config.event_capacity = 1;
    let (_server, conn, client) = connect_raw(ServerOpts::default(), config).await?;
    // Subscribed, but the handler never reads.
    let _unread = client.incoming_requests();

    let ServerConnection {
        handle,
        mut incoming,
        ..
    } = conn;
    let echo = {
        let handle = handle.clone();
        tokio::spawn(async move {
            while let Some(msg) = incoming.recv().await {
                if let Incoming::Request { id, payload, .. } = msg {
                    handle.respond(id, payload).await?;
                }
            }
            Ok::<(), TransportError>(())
        })
    };

    let mut flood = Vec::new();
    for i in 0..8u8 {
        let handle = handle.clone();
        flood.push(tokio::spawn(async move {
            handle.request(vec![i], Priority::Normal).await
        }));
    }

    let resp = tokio::time::timeout(
        Duration::from_secs(5),
        client.request(b"mine".to_vec(), Priority::Normal),
    )
    .await??;
    assert_eq!(resp, b"mine");

    // Requests the queue took wait for a handler that never comes; the rest are refused.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut refused = 0;
    for task in flood {
        if let Ok(result) = tokio::time::timeout_at(deadline, task).await
            && result?.is_err()
        {
            refused += 1;
        }
    }
    assert!(refused > 0, "a full queue must refuse requests");
    echo.abort();
    Ok(())
}
