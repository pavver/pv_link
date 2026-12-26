//! End-to-end tests of the blocking (`std::net`) client against the tokio server.

mod common;

use common::{RawServer, start_raw_server};
use pv_link::{
    AcceptAll, BlockingConfig, BlockingConnection, CloseInfo, CloseReason, Incoming, Keypair,
    NoAuth, Priority, ServerConfig, ServerConnection, TransportError,
};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const GUARD: Duration = Duration::from_secs(5);

async fn server_with(
    configure: impl FnOnce(&mut ServerConfig),
) -> Result<RawServer, Box<dyn std::error::Error + Send + Sync>> {
    let mut config = ServerConfig::new("TEST", "1", Keypair::generate()?)?;
    configure(&mut config);
    start_raw_server(config, Arc::new(AcceptAll)).await
}

fn client_config(server: &RawServer) -> Result<BlockingConfig, TransportError> {
    let mut cfg = BlockingConfig::new(format!("ws://{}/ws", server.addr), "TEST", "1")?;
    cfg.pinned_server_key = Some(server.key);
    Ok(cfg)
}

async fn accept_one(
    server: &mut RawServer,
) -> Result<ServerConnection, Box<dyn std::error::Error + Send + Sync>> {
    tokio::time::timeout(GUARD, server.connections.recv())
        .await?
        .ok_or_else(|| "server did not accept connection".into())
}

fn spawn_client<T: Send + 'static>(
    cfg: BlockingConfig,
    run: impl FnOnce(BlockingConnection) -> Result<T, TransportError> + Send + 'static,
) -> Result<JoinHandle<Result<T, TransportError>>, TransportError> {
    let device = Keypair::generate()?;
    Ok(std::thread::spawn(move || {
        let client = BlockingConnection::connect(cfg, &device, NoAuth)?;
        run(client)
    }))
}

async fn join_client<T: Send + 'static>(
    handle: JoinHandle<Result<T, TransportError>>,
) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
    let res = tokio::task::spawn_blocking(move || handle.join())
        .await?
        .map_err(|_| "client thread panicked")??;
    Ok(res)
}

fn gate() -> (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
) {
    std::sync::mpsc::sync_channel(1)
}

fn wait_gate(rx: &std::sync::mpsc::Receiver<()>) -> Result<(), TransportError> {
    rx.recv_timeout(GUARD)
        .map_err(|_| TransportError::RequestTimeout)
}

async fn answer_one_request(
    conn: &mut ServerConnection,
    expected: &[u8],
    reply: &[u8],
) -> TestResult {
    match tokio::time::timeout(GUARD, conn.incoming.recv()).await? {
        Some(Incoming::Request { id, payload, .. }) => {
            assert_eq!(payload, expected);
            conn.handle.respond(id, reply.to_vec()).await?;
            Ok(())
        }
        other => Err(format!("expected Request, got {other:?}").into()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_and_response() -> TestResult {
    let mut server = server_with(|_| {}).await?;
    let client_thread = spawn_client(client_config(&server)?, |client| {
        let resp = client.request(b"ping-req".to_vec(), Priority::Normal, GUARD)?;
        client.close();
        Ok(resp)
    })?;

    let mut conn = accept_one(&mut server).await?;
    answer_one_request(&mut conn, b"ping-req", b"pong-resp").await?;

    assert_eq!(join_client(client_thread).await?, b"pong-resp");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_request_answered_by_blocking_client() -> TestResult {
    let mut server = server_with(|_| {}).await?;
    let client_thread = spawn_client(client_config(&server)?, |client| {
        let rx = client.incoming();
        match rx.recv_timeout(GUARD) {
            Ok((Incoming::Request { id, payload, .. }, responder)) => {
                assert_eq!(payload, b"cmd:reboot");
                responder.respond(id, b"ok:rebooting".to_vec())?;
            }
            other => {
                return Err(TransportError::Protocol(format!(
                    "expected Request, got {other:?}"
                )));
            }
        }
        client.close();
        Ok(())
    })?;

    let conn = accept_one(&mut server).await?;
    let resp = tokio::time::timeout(
        GUARD,
        conn.handle
            .request(b"cmd:reboot".to_vec(), Priority::Normal),
    )
    .await??;
    assert_eq!(resp, b"ok:rebooting");

    join_client(client_thread).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_both_ways() -> TestResult {
    let mut server = server_with(|_| {}).await?;
    let client_thread = spawn_client(client_config(&server)?, |client| {
        let rx = client.incoming();
        client.send_event(b"from-esp".to_vec(), Priority::Normal)?;
        let got = match rx.recv_timeout(GUARD) {
            Ok((Incoming::Event { payload, .. }, _)) => payload,
            other => {
                return Err(TransportError::Protocol(format!(
                    "expected Event, got {other:?}"
                )));
            }
        };
        client.close();
        Ok(got)
    })?;

    let mut conn = accept_one(&mut server).await?;
    conn.handle
        .send_event(b"from-server".to_vec(), Priority::Normal)
        .await?;
    match tokio::time::timeout(GUARD, conn.incoming.recv()).await? {
        Some(Incoming::Event { payload, .. }) => assert_eq!(payload, b"from-esp"),
        other => return Err(format!("expected Event, got {other:?}").into()),
    }

    assert_eq!(join_client(client_thread).await?, b"from-server");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unclaimed_request_is_refused_as_unavailable() -> TestResult {
    let mut server = server_with(|_| {}).await?;
    let (done_tx, done_rx) = gate();
    let client_thread = spawn_client(client_config(&server)?, move |client| {
        // Intentionally do not subscribe to `client.incoming()`.
        wait_gate(&done_rx)?;
        client.close();
        Ok(())
    })?;

    let conn = accept_one(&mut server).await?;
    let res = tokio::time::timeout(
        GUARD,
        conn.handle.request(b"unhandled".to_vec(), Priority::Normal),
    )
    .await?;
    assert!(matches!(res, Err(TransportError::Protocol(_))), "{res:?}");
    done_tx.send(())?;

    join_client(client_thread).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_close_is_seen_by_server() -> TestResult {
    let mut server = server_with(|_| {}).await?;
    let (ready_tx, ready_rx) = gate();
    let client_thread = spawn_client(client_config(&server)?, move |client| {
        wait_gate(&ready_rx)?;
        client.close();
        assert!(!client.is_open());
        Ok(client.close_info())
    })?;

    let mut conn = accept_one(&mut server).await?;
    ready_tx.send(())?;

    assert!(
        tokio::time::timeout(GUARD, conn.incoming.recv())
            .await?
            .is_none()
    );
    tokio::time::timeout(GUARD, conn.handle.closed()).await?;
    assert_eq!(
        conn.handle.close_info(),
        Some(CloseInfo {
            reason: CloseReason::Normal,
            by_peer: true,
        })
    );

    assert_eq!(
        join_client(client_thread).await?,
        Some(CloseInfo {
            reason: CloseReason::Normal,
            by_peer: false,
        })
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_pinned_key_fails_setup() -> TestResult {
    let server = server_with(|_| {}).await?;
    let wrong_key = Keypair::generate()?.public;
    let mut cfg = BlockingConfig::new(format!("ws://{}/ws", server.addr), "TEST", "1")?;
    cfg.pinned_server_key = Some(wrong_key);
    let device = Keypair::generate()?;

    let res =
        tokio::task::spawn_blocking(move || BlockingConnection::connect(cfg, &device, NoAuth))
            .await?;
    assert!(
        matches!(res, Err(TransportError::ServerKeyMismatch { .. })),
        "{res:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeat_keeps_idle_connection_open() -> TestResult {
    let client_interval = Duration::from_millis(120);
    let timeout = Duration::from_secs(2);
    // Longer server interval ensures the client initiates Ping so client.rtt() is deterministic.
    let mut server = server_with(|cfg| {
        cfg.heartbeat_interval = Duration::from_secs(5);
        cfg.heartbeat_timeout = timeout;
    })
    .await?;
    let mut cfg = client_config(&server)?;
    cfg.limits.heartbeat_interval = client_interval;
    cfg.limits.heartbeat_timeout = timeout;

    let client_thread = spawn_client(cfg, move |client| {
        std::thread::sleep(client_interval * 3);
        assert!(
            client.is_open(),
            "connection should stay open past heartbeat"
        );
        assert!(
            client.rtt().is_some(),
            "heartbeat pong should have recorded RTT"
        );
        let resp = client.request(b"after-idle".to_vec(), Priority::Normal, GUARD)?;
        client.close();
        Ok(resp)
    })?;

    let mut conn = accept_one(&mut server).await?;
    answer_one_request(&mut conn, b"after-idle", b"still-alive").await?;

    assert_eq!(join_client(client_thread).await?, b"still-alive");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_timeout_sends_cancel_to_server() -> TestResult {
    let mut server = server_with(|_| {}).await?;
    let (done_tx, done_rx) = gate();
    let client_thread = spawn_client(client_config(&server)?, move |client| {
        let res = client.request(
            b"slow".to_vec(),
            Priority::Normal,
            Duration::from_millis(80),
        );
        assert_eq!(res, Err(TransportError::RequestTimeout));
        wait_gate(&done_rx)?;
        client.close();
        Ok(())
    })?;

    let mut conn = accept_one(&mut server).await?;
    let req_id = match tokio::time::timeout(GUARD, conn.incoming.recv()).await? {
        Some(Incoming::Request { id, payload, .. }) => {
            assert_eq!(payload, b"slow");
            id
        }
        other => return Err(format!("expected Request, got {other:?}").into()),
    };
    match tokio::time::timeout(GUARD, conn.incoming.recv()).await? {
        Some(Incoming::Cancel { id }) => assert_eq!(id, req_id),
        other => return Err(format!("expected Cancel, got {other:?}").into()),
    }
    done_tx.send(())?;

    join_client(client_thread).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_messages_are_refused_or_dropped_without_closing() -> TestResult {
    let mut server = server_with(|_| {}).await?;
    let mut cfg = client_config(&server)?;
    cfg.limits.max_message_size = 1024;
    let (stage_tx, stage_rx) = std::sync::mpsc::sync_channel::<()>(1);

    let client_thread = spawn_client(cfg, move |client| {
        let rx = client.incoming();
        // 1) Client requests an oversized response -> fails as MessageTooLarge.
        let big = client.request(b"want-big".to_vec(), Priority::Normal, GUARD);
        assert_eq!(big, Err(TransportError::MessageTooLarge { max: 1024 }));
        stage_tx
            .send(())
            .map_err(|_| TransportError::ConnectionLost)?;

        // 2) Server sends an oversized request (refused automatically) and oversized event
        //    (dropped automatically), then a small request that still reaches us.
        match rx.recv_timeout(GUARD) {
            Ok((Incoming::Request { id, payload, .. }, responder)) => {
                assert_eq!(payload, b"small-ok");
                responder.respond(id, b"ack".to_vec())?;
            }
            other => {
                return Err(TransportError::Protocol(format!(
                    "expected small Request, got {other:?}"
                )));
            }
        }
        client.close();
        Ok(())
    })?;

    let mut conn = accept_one(&mut server).await?;
    // Respond with a 4 KiB payload: server refuses locally and sends ErrorCode::MessageTooLarge.
    match tokio::time::timeout(GUARD, conn.incoming.recv()).await? {
        Some(Incoming::Request { id, payload, .. }) => {
            assert_eq!(payload, b"want-big");
            assert_eq!(
                conn.handle.respond(id, vec![7; 4096]).await,
                Err(TransportError::MessageTooLarge { max: 1024 })
            );
        }
        other => return Err(format!("expected Request, got {other:?}").into()),
    }
    tokio::task::spawn_blocking(move || stage_rx.recv_timeout(GUARD)).await??;

    // Oversized server request must be refused as MessageTooLarge.
    let refused =
        tokio::time::timeout(GUARD, conn.handle.request(vec![9; 4096], Priority::Normal)).await?;
    assert_eq!(refused, Err(TransportError::MessageTooLarge { max: 1024 }));

    // A subsequent small request still succeeds.
    let ack = tokio::time::timeout(
        GUARD,
        conn.handle.request(b"small-ok".to_vec(), Priority::Normal),
    )
    .await??;
    assert_eq!(ack, b"ack");

    join_client(client_thread).await?;
    Ok(())
}
