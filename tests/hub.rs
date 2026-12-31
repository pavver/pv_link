//! End-to-end tests of the single-thread blocking [`Hub`] driven by pushed WebSocket frames
//! against `pv_link`'s tokio `TransportClient`.

#[path = "common/pushed.rs"]
mod pushed;

use pushed::{GUARD, connect_tokio_client, start_hub_ws_server, wait_connected};
use pv_link::{
    AuthDecision, AuthStep, BlockingAcceptAuth, ConnectionId, FrameSink, Hub, HubConfig, HubCtx,
    HubHandler, Keypair, NoAuth, Priority, PublicKey, TransportError, TransportState,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

struct DummySink {
    closes: Arc<AtomicUsize>,
}

impl DummySink {
    fn new() -> (Box<Self>, Arc<AtomicUsize>) {
        let closes = Arc::new(AtomicUsize::new(0));
        (
            Box::new(Self {
                closes: Arc::clone(&closes),
            }),
            closes,
        )
    }
}

impl FrameSink for DummySink {
    fn send_binary(&self, _bytes: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn send_text(&self, _text: &str) -> std::io::Result<()> {
        Ok(())
    }
    fn close(&self) {
        self.closes.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_and_response() -> TestResult {
    struct EchoHandler;
    impl HubHandler for EchoHandler {
        fn on_request(
            &mut self,
            ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            id: u32,
            payload: Vec<u8>,
        ) {
            let mut reply = b"reply:".to_vec();
            reply.extend_from_slice(&payload);
            ctx.respond(conn, id, reply).expect("respond");
        }
    }

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(cfg, NoAuth, EchoHandler)?;
    let server = start_hub_ws_server(hub, key.public).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-1")?;

    let resp = tokio::time::timeout(
        GUARD,
        client.request(b"get:status".to_vec(), Priority::Normal),
    )
    .await??;
    assert_eq!(resp, b"reply:get:status");

    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streamed_response_from_hub() -> TestResult {
    struct StreamHandler;
    impl HubHandler for StreamHandler {
        fn on_request(
            &mut self,
            ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            id: u32,
            payload: Vec<u8>,
        ) {
            assert_eq!(payload, b"logs");
            ctx.stream_item(conn, id, b"line-1".to_vec())
                .expect("item 1");
            ctx.stream_item(conn, id, b"line-2".to_vec())
                .expect("item 2");
            ctx.stream_item(conn, id, b"line-3".to_vec())
                .expect("item 3");
            ctx.stream_end(conn, id, None).expect("stream end");
        }
    }

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(cfg, NoAuth, StreamHandler)?;
    let server = start_hub_ws_server(hub, key.public).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-stream")?;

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
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_both_ways() -> TestResult {
    struct EventHandler {
        got_tx: std_mpsc::SyncSender<Vec<u8>>,
    }
    impl HubHandler for EventHandler {
        fn on_open(
            &mut self,
            ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            _peer_key: &PublicKey,
            _auth_payload: &[u8],
        ) {
            ctx.send_event(conn, b"telemetry:42".to_vec(), Priority::Normal)
                .expect("send event");
        }

        fn on_event(&mut self, _ctx: &mut HubCtx<'_>, _conn: ConnectionId, payload: Vec<u8>) {
            self.got_tx.send(payload).expect("report event");
        }
    }

    let (got_tx, got_rx) = std_mpsc::sync_channel(4);
    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(cfg, NoAuth, EventHandler { got_tx })?;
    let server = start_hub_ws_server(hub, key.public).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-ev")?;
    let mut client_events = client.incoming_events();

    wait_connected(&client).await?;
    client
        .send_event(b"client-note".to_vec(), Priority::Normal)
        .await?;

    let from_device = tokio::time::timeout(GUARD, client_events.recv())
        .await?
        .ok_or("client event channel closed")?;
    assert_eq!(from_device, b"telemetry:42");

    let from_client = tokio::task::spawn_blocking(move || got_rx.recv_timeout(GUARD)).await??;
    assert_eq!(from_client, b"client-note");

    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wake_at_drives_periodic_pushes() -> TestResult {
    struct PeriodicHandler {
        conn: Option<ConnectionId>,
        ticks: u8,
    }
    impl HubHandler for PeriodicHandler {
        fn on_open(
            &mut self,
            ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            _peer_key: &PublicKey,
            _auth_payload: &[u8],
        ) {
            self.conn = Some(conn);
            ctx.wake_at(Instant::now() + Duration::from_millis(20));
        }

        fn on_wake(&mut self, ctx: &mut HubCtx<'_>) {
            let Some(conn) = self.conn else { return };
            self.ticks += 1;
            let payload = format!("tick-{}", self.ticks).into_bytes();
            if ctx.send_event(conn, payload, Priority::Normal).is_ok() && self.ticks < 3 {
                ctx.wake_at(Instant::now() + Duration::from_millis(20));
            }
        }
    }

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(
        cfg,
        NoAuth,
        PeriodicHandler {
            conn: None,
            ticks: 0,
        },
    )?;
    let server = start_hub_ws_server(hub, key.public).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-wake")?;
    let mut events = client.incoming_events();

    let mut got = Vec::new();
    for _ in 0..3 {
        let ev = tokio::time::timeout(GUARD, events.recv())
            .await?
            .ok_or("event stream closed")?;
        got.push(ev);
    }
    assert_eq!(
        got,
        vec![b"tick-1".to_vec(), b"tick-2".to_vec(), b"tick-3".to_vec()]
    );

    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broadcast_event_from_another_thread_reaches_all_clients() -> TestResult {
    struct TrackOpen {
        open_tx: std_mpsc::SyncSender<ConnectionId>,
    }
    impl HubHandler for TrackOpen {
        fn on_open(
            &mut self,
            _ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            _peer_key: &PublicKey,
            _auth_payload: &[u8],
        ) {
            self.open_tx.send(conn).expect("report open");
        }
    }

    let (open_tx, open_rx) = std_mpsc::sync_channel(4);
    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(cfg, NoAuth, TrackOpen { open_tx })?;
    let handle = hub.handle();
    let server = start_hub_ws_server(hub, key.public).await?;

    let client_a = connect_tokio_client(server.addr, server.key, "dev-ba")?;
    let client_b = connect_tokio_client(server.addr, server.key, "dev-bb")?;
    let mut events_a = client_a.incoming_events();
    let mut events_b = client_b.incoming_events();

    wait_connected(&client_a).await?;
    wait_connected(&client_b).await?;
    tokio::task::spawn_blocking(move || -> Result<(), std_mpsc::RecvTimeoutError> {
        open_rx.recv_timeout(GUARD)?;
        open_rx.recv_timeout(GUARD)?;
        Ok(())
    })
    .await??;

    std::thread::spawn(move || {
        handle
            .broadcast_event(b"sensor:23.5C".to_vec(), Priority::Normal)
            .expect("broadcast");
    })
    .join()
    .expect("sensor thread");

    let (ev_a, ev_b) = tokio::join!(
        tokio::time::timeout(GUARD, events_a.recv()),
        tokio::time::timeout(GUARD, events_b.recv()),
    );
    assert_eq!(ev_a?.ok_or("a closed")?, b"sensor:23.5C");
    assert_eq!(ev_b?.ok_or("b closed")?, b"sensor:23.5C");

    client_a.shutdown();
    client_b.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn several_clients_at_once() -> TestResult {
    struct EchoHandler;
    impl HubHandler for EchoHandler {
        fn on_request(
            &mut self,
            ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            id: u32,
            payload: Vec<u8>,
        ) {
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&payload);
            ctx.respond(conn, id, out).expect("respond");
        }
    }

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(cfg, NoAuth, EchoHandler)?;
    let server = start_hub_ws_server(hub, key.public).await?;

    let client_a = connect_tokio_client(server.addr, server.key, "dev-a")?;
    let client_b = connect_tokio_client(server.addr, server.key, "dev-b")?;
    let client_c = connect_tokio_client(server.addr, server.key, "dev-c")?;

    let (resp_a, resp_b, resp_c) = tokio::join!(
        tokio::time::timeout(
            GUARD,
            client_a.request(b"from-a".to_vec(), Priority::Normal)
        ),
        tokio::time::timeout(
            GUARD,
            client_b.request(b"from-b".to_vec(), Priority::Normal)
        ),
        tokio::time::timeout(
            GUARD,
            client_c.request(b"from-c".to_vec(), Priority::Normal)
        ),
    );
    assert_eq!(resp_a??, b"echo:from-a");
    assert_eq!(resp_b??, b"echo:from-b");
    assert_eq!(resp_c??, b"echo:from-c");

    client_a.shutdown();
    client_b.shutdown();
    client_c.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshakes_are_serialized() -> TestResult {
    struct SlowAuth {
        active: Arc<AtomicUsize>,
        max_concurrent: Arc<AtomicUsize>,
        calls: Arc<AtomicUsize>,
    }
    impl BlockingAcceptAuth for SlowAuth {
        fn authenticate(
            &mut self,
            _peer_key: &PublicKey,
            _step: AuthStep,
            _payload: &[u8],
        ) -> AuthDecision {
            let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(80));
            self.active.fetch_sub(1, Ordering::SeqCst);
            self.calls.fetch_add(1, Ordering::SeqCst);
            AuthDecision::Accepted {
                payload: Vec::new(),
            }
        }
    }
    struct NoopHandler;
    impl HubHandler for NoopHandler {}

    let active = Arc::new(AtomicUsize::new(0));
    let max_concurrent = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(
        cfg,
        SlowAuth {
            active: Arc::clone(&active),
            max_concurrent: Arc::clone(&max_concurrent),
            calls: Arc::clone(&calls),
        },
        NoopHandler,
    )?;
    let server = start_hub_ws_server(hub, key.public).await?;

    let started = Instant::now();
    let client_a = connect_tokio_client(server.addr, server.key, "dev-s1")?;
    let client_b = connect_tokio_client(server.addr, server.key, "dev-s2")?;

    let (res_a, res_b) = tokio::join!(wait_connected(&client_a), wait_connected(&client_b));
    res_a?;
    res_b?;

    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(max_concurrent.load(Ordering::SeqCst), 1);
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "two 80ms serialized handshakes should take >= 150ms, took {:?}",
        started.elapsed()
    );

    client_a.shutdown();
    client_b.shutdown();
    Ok(())
}

#[test]
fn max_connections_and_max_waiting_handshakes_are_refused() -> Result<(), TransportError> {
    struct NoopHandler;
    impl HubHandler for NoopHandler {}

    // 1) max_waiting_handshakes = 1 -> 1 active + 1 waiting accepted, 3rd refused.
    let key = Keypair::generate()?;
    let mut cfg = HubConfig::new("TEST", "1", key.clone())?;
    cfg.max_connections = 4;
    cfg.max_waiting_handshakes = 1;
    let hub = Hub::start(cfg, NoAuth, NoopHandler)?;

    let (s1, _) = DummySink::new();
    let (s2, _) = DummySink::new();
    let (s3, _) = DummySink::new();
    let _f1 = hub.accept(s1)?;
    let _f2 = hub.accept(s2)?;
    assert_eq!(hub.accept(s3).unwrap_err(), TransportError::BufferFull);
    hub.shutdown();

    // 2) max_connections = 1 -> 1st accepted, 2nd refused even if max_waiting_handshakes > 0.
    let mut cfg = HubConfig::new("TEST", "1", key)?;
    cfg.max_connections = 1;
    cfg.max_waiting_handshakes = 4;
    let hub = Hub::start(cfg, NoAuth, NoopHandler)?;

    let (s1, _) = DummySink::new();
    let (s2, _) = DummySink::new();
    let _f1 = hub.accept(s1)?;
    assert_eq!(hub.accept(s2).unwrap_err(), TransportError::BufferFull);
    hub.shutdown();
    Ok(())
}

#[test]
fn handshake_timeout_closes_silent_peer_and_frees_slot() -> Result<(), TransportError> {
    struct NoopHandler;
    impl HubHandler for NoopHandler {}

    let key = Keypair::generate()?;
    let mut cfg = HubConfig::new("TEST", "1", key)?;
    cfg.max_connections = 1;
    cfg.handshake_timeout = Duration::from_millis(50);
    let hub = Hub::start(cfg, NoAuth, NoopHandler)?;

    let (sink, closes) = DummySink::new();
    let _feeder = hub.accept(sink)?;

    let deadline = Instant::now() + GUARD;
    while closes.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        closes.load(Ordering::SeqCst),
        1,
        "silent handshake must time out and close sink"
    );

    // Slot is free again.
    let (sink2, _) = DummySink::new();
    let _feeder2 = hub.accept(sink2)?;
    hub.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_disconnect_calls_on_close_and_frees_slot() -> TestResult {
    struct TrackClose {
        closed_tx: std_mpsc::SyncSender<ConnectionId>,
    }
    impl HubHandler for TrackClose {
        fn on_close(&mut self, _ctx: &mut HubCtx<'_>, conn: ConnectionId) {
            self.closed_tx.send(conn).expect("report close");
        }
    }

    let (closed_tx, closed_rx) = std_mpsc::sync_channel(4);
    let key = Keypair::generate()?;
    let mut cfg = HubConfig::new("TEST", "1", key.clone())?;
    cfg.max_connections = 1;
    let hub = Hub::start(cfg, NoAuth, TrackClose { closed_tx })?;
    let server = start_hub_ws_server(hub, key.public).await?;

    let client1 = connect_tokio_client(server.addr, server.key, "dev-c1")?;
    wait_connected(&client1).await?;
    client1.shutdown();

    let _closed_id = tokio::task::spawn_blocking(move || closed_rx.recv_timeout(GUARD)).await??;

    // A second client can now connect into the freed single slot.
    let client2 = connect_tokio_client(server.addr, server.key, "dev-c2")?;
    wait_connected(&client2).await?;
    client2.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_rejection_fails_client_and_frees_slot() -> TestResult {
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
    struct NoOpenHandler {
        opens: Arc<AtomicUsize>,
    }
    impl HubHandler for NoOpenHandler {
        fn on_open(
            &mut self,
            _ctx: &mut HubCtx<'_>,
            _conn: ConnectionId,
            _peer_key: &PublicKey,
            _auth_payload: &[u8],
        ) {
            self.opens.fetch_add(1, Ordering::SeqCst);
        }
    }

    let opens = Arc::new(AtomicUsize::new(0));
    let key = Keypair::generate()?;
    let mut cfg = HubConfig::new("TEST", "1", key.clone())?;
    cfg.max_connections = 1;
    let hub = Hub::start(
        cfg,
        RejectAll,
        NoOpenHandler {
            opens: Arc::clone(&opens),
        },
    )?;
    let server = start_hub_ws_server(hub, key.public).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-reject")?;

    let mut state = client.state();
    tokio::time::timeout(GUARD, async {
        while !matches!(*state.borrow(), TransportState::Unauthorized) {
            state.changed().await?;
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;

    assert_eq!(opens.load(Ordering::SeqCst), 0);
    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_close_and_send_error() -> TestResult {
    struct ErrorAndCloseHandler;
    impl HubHandler for ErrorAndCloseHandler {
        fn on_request(
            &mut self,
            ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            id: u32,
            payload: Vec<u8>,
        ) {
            if payload == b"fail" {
                ctx.send_error(conn, id, pv_link::frame::ErrorCode::Unavailable)
                    .expect("send error");
            } else if payload == b"bye" {
                ctx.respond(conn, id, b"ok".to_vec()).expect("respond");
                ctx.close(conn).expect("close");
            }
        }
    }

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(cfg, NoAuth, ErrorAndCloseHandler)?;
    let server = start_hub_ws_server(hub, key.public).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-err")?;

    let err = tokio::time::timeout(GUARD, client.request(b"fail".to_vec(), Priority::Normal))
        .await?
        .unwrap_err();
    assert!(matches!(err, TransportError::Protocol(_)));

    let resp =
        tokio::time::timeout(GUARD, client.request(b"bye".to_vec(), Priority::Normal)).await??;
    assert_eq!(resp, b"ok");

    let deadline = Instant::now() + GUARD;
    while server.sink_closes.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(server.sink_closes.load(Ordering::SeqCst), 1);

    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_upload_body_is_refused_with_unavailable() -> TestResult {
    struct DeferHandler;
    impl HubHandler for DeferHandler {
        fn on_request(
            &mut self,
            _ctx: &mut HubCtx<'_>,
            _conn: ConnectionId,
            _id: u32,
            _payload: Vec<u8>,
        ) {
        }
    }

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(cfg, NoAuth, DeferHandler)?;
    let server = start_hub_ws_server(hub, key.public).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-upload")?;

    let body = futures_util::stream::iter([b"chunk-1".to_vec()]);
    let err = tokio::time::timeout(
        GUARD,
        client.request_with_body(b"upload".to_vec(), Priority::Normal, body),
    )
    .await?
    .unwrap_err();
    assert_eq!(
        err,
        TransportError::Protocol("peer refused the request".into())
    );

    client.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handler_takes_a_peer_upload_body_and_answers_at_its_end() -> TestResult {
    struct Collect {
        got: Vec<u8>,
    }
    impl HubHandler for Collect {
        fn on_body(&mut self, _ctx: &mut HubCtx<'_>, _conn: ConnectionId, _id: u32, item: Vec<u8>) {
            self.got.extend_from_slice(&item);
        }
        fn on_body_end(
            &mut self,
            ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            id: u32,
            error: Option<Vec<u8>>,
        ) {
            assert_eq!(error, None);
            let got = std::mem::take(&mut self.got);
            ctx.respond(conn, id, format!("{} bytes", got.len()).into_bytes())
                .expect("respond");
        }
    }

    let key = Keypair::generate()?;
    let mut cfg = HubConfig::new("TEST", "1", key.clone())?;
    cfg.limits.incoming_capacity = 2;
    let hub = Hub::start(cfg, NoAuth, Collect { got: Vec::new() })?;
    let server = start_hub_ws_server(hub, key.public).await?;
    let client = connect_tokio_client(server.addr, server.key, "dev-upload")?;

    let body = futures_util::stream::iter((0..40).map(|i| vec![i as u8; 1000]));
    let answer = tokio::time::timeout(
        GUARD,
        client.request_with_body(b"upload".to_vec(), Priority::Normal, body),
    )
    .await??;
    assert_eq!(answer, b"40000 bytes");

    client.shutdown();
    Ok(())
}

#[test]
fn shutdown_closes_accepted_sink_and_disconnects_feeder() -> Result<(), TransportError> {
    struct NoopHandler;
    impl HubHandler for NoopHandler {}

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key)?;
    let hub = Hub::start(cfg, NoAuth, NoopHandler)?;

    let (sink, closes) = DummySink::new();
    let feeder = hub.accept(sink)?;
    hub.shutdown();

    assert_eq!(closes.load(Ordering::SeqCst), 1);
    assert_eq!(
        feeder.feed(b"late".to_vec()),
        Err(TransportError::ConnectionLost)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_calls_on_close_for_open_connections() -> TestResult {
    struct TrackClose {
        open_tx: std_mpsc::SyncSender<ConnectionId>,
        closed_tx: std_mpsc::SyncSender<ConnectionId>,
    }
    impl HubHandler for TrackClose {
        fn on_open(
            &mut self,
            _ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            _peer_key: &PublicKey,
            _auth_payload: &[u8],
        ) {
            self.open_tx.send(conn).expect("report open");
        }

        fn on_close(&mut self, _ctx: &mut HubCtx<'_>, conn: ConnectionId) {
            self.closed_tx.send(conn).expect("report close");
        }
    }

    let (open_tx, open_rx) = std_mpsc::sync_channel(4);
    let (closed_tx, closed_rx) = std_mpsc::sync_channel(4);
    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key.clone())?;
    let hub = Hub::start(cfg, NoAuth, TrackClose { open_tx, closed_tx })?;
    let server = start_hub_ws_server(hub, key.public).await?;

    let client = connect_tokio_client(server.addr, server.key, "dev-shutdown")?;
    wait_connected(&client).await?;
    let _open_id = tokio::task::spawn_blocking(move || open_rx.recv_timeout(GUARD)).await??;

    server.hub.shutdown();
    let _closed_id = tokio::task::spawn_blocking(move || closed_rx.recv_timeout(GUARD)).await??;
    client.shutdown();
    Ok(())
}

#[test]
fn drop_hub_without_shutdown_closes_connections_and_stops_hub() -> Result<(), TransportError> {
    struct NoopHandler;
    impl HubHandler for NoopHandler {}

    let key = Keypair::generate()?;
    let cfg = HubConfig::new("TEST", "1", key)?;
    let hub = Hub::start(cfg, NoAuth, NoopHandler)?;
    let handle = hub.handle();

    let (sink, closes) = DummySink::new();
    let feeder = hub.accept(sink)?;

    drop(hub);

    assert_eq!(closes.load(Ordering::SeqCst), 1);
    assert_eq!(
        handle.broadcast_event(b"after-drop".to_vec(), Priority::Normal),
        Err(TransportError::Shutdown)
    );
    assert_eq!(
        feeder.feed(b"late".to_vec()),
        Err(TransportError::ConnectionLost)
    );
    Ok(())
}

#[test]
fn disconnected_waiting_peer_frees_handshake_slot() -> Result<(), TransportError> {
    struct NoopHandler;
    impl HubHandler for NoopHandler {}

    let key = Keypair::generate()?;
    let mut cfg = HubConfig::new("TEST", "1", key)?;
    cfg.max_connections = 4;
    cfg.max_waiting_handshakes = 1;
    cfg.handshake_timeout = Duration::from_secs(10);
    let hub = Hub::start(cfg, NoAuth, NoopHandler)?;

    let (s1, _) = DummySink::new();
    let (s2, closes2) = DummySink::new();
    let (s3, _) = DummySink::new();
    let _f1 = hub.accept(s1)?;
    let f2 = hub.accept(s2)?;
    assert_eq!(hub.accept(s3).unwrap_err(), TransportError::BufferFull);

    // Peer 2 disconnects while waiting behind peer 1's active handshake.
    f2.disconnected();
    drop(f2);

    let deadline = Instant::now() + GUARD;
    while closes2.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        closes2.load(Ordering::SeqCst),
        1,
        "disconnected waiting peer must be pruned and its sink closed"
    );

    // Freed slot accepts a new peer within the waiting bound.
    let (s4, _) = DummySink::new();
    let _f4 = hub.accept(s4)?;
    hub.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_established_peer_times_out_and_calls_on_close() -> TestResult {
    use futures_util::{SinkExt, StreamExt};
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio_tungstenite::tungstenite::protocol::Message;

    struct BlackholeSink {
        tx: mpsc::UnboundedSender<Option<Message>>,
        blackhole: Arc<AtomicBool>,
    }

    impl FrameSink for BlackholeSink {
        fn send_binary(&self, bytes: &[u8]) -> std::io::Result<()> {
            if self.blackhole.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.tx
                .send(Some(Message::Binary(bytes.to_vec().into())))
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))
        }

        fn send_text(&self, text: &str) -> std::io::Result<()> {
            if self.blackhole.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.tx
                .send(Some(Message::Text(text.to_string().into())))
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))
        }

        fn close(&self) {
            if self.tx.send(None).is_err() {
                tracing::trace!("ws writer already closed");
            }
        }
    }

    struct TimeoutHandler {
        blackhole: Arc<AtomicBool>,
        closed_tx: std_mpsc::SyncSender<ConnectionId>,
    }

    impl HubHandler for TimeoutHandler {
        fn on_open(
            &mut self,
            _ctx: &mut HubCtx<'_>,
            _conn: ConnectionId,
            _peer_key: &PublicKey,
            _auth_payload: &[u8],
        ) {
            self.blackhole.store(true, Ordering::SeqCst);
        }

        fn on_close(&mut self, _ctx: &mut HubCtx<'_>, conn: ConnectionId) {
            self.closed_tx.send(conn).expect("report close");
        }
    }

    let blackhole = Arc::new(AtomicBool::new(false));
    let (closed_tx, closed_rx) = std_mpsc::sync_channel(4);
    let key = Keypair::generate()?;
    let mut cfg = HubConfig::new("TEST", "1", key.clone())?;
    cfg.limits.heartbeat_interval = Duration::from_millis(80);
    cfg.limits.heartbeat_timeout = Duration::from_millis(120);
    let hub = Arc::new(Hub::start(
        cfg,
        NoAuth,
        TimeoutHandler {
            blackhole: Arc::clone(&blackhole),
            closed_tx,
        },
    )?);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let accept_hub = Arc::clone(&hub);
    let bridge_blackhole = Arc::clone(&blackhole);
    let bridge = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(ws) = tokio_tungstenite::accept_async(tcp).await else {
            return;
        };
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
        let Ok(feeder) = accept_hub.accept(Box::new(BlackholeSink {
            tx: out_tx,
            blackhole: Arc::clone(&bridge_blackhole),
        })) else {
            writer.abort();
            return;
        };
        while let Some(frame) = ws_stream.next().await {
            if bridge_blackhole.load(Ordering::SeqCst) {
                continue;
            }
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
        // Keep feeder alive while blackholed so only the session timeout can close it.
        std::future::pending::<()>().await;
    });

    let client = connect_tokio_client(addr, key.public, "dev-silent")?;

    let _closed_id = tokio::task::spawn_blocking(move || closed_rx.recv_timeout(GUARD)).await??;

    bridge.abort();
    client.shutdown();
    hub.shutdown();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sequential_handshakes_exceeding_waiting_bound_are_accepted() -> TestResult {
    struct NoopHandler;
    impl HubHandler for NoopHandler {}

    let key = Keypair::generate()?;
    let mut cfg = HubConfig::new("TEST", "1", key.clone())?;
    cfg.max_connections = 4;
    cfg.max_waiting_handshakes = 1;
    let hub = Hub::start(cfg, NoAuth, NoopHandler)?;
    let server = start_hub_ws_server(hub, key.public).await?;

    let mut clients = Vec::new();
    for i in 0..4 {
        let client = connect_tokio_client(server.addr, server.key, &format!("dev-seq-{i}"))?;
        wait_connected(&client).await?;
        clients.push(client);
    }

    for client in clients {
        client.shutdown();
    }
    Ok(())
}
