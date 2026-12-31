//! End-to-end tests of a blocking [`Hub`] that dials a tokio server itself ([`Hub::dial`]) and
//! answers that server's requests, from the hub thread and from threads of its own.

mod common;

use common::{RawServer, start_raw_server};
use pv_link::{
    AcceptAll, ConnectionId, DialedLink, Hub, HubConfig, HubCtx, HubHandle, HubHandler, Keypair,
    NoAuth, Priority, PublicKey, ServerConfig, ServerConnection, TransportError,
};
use std::sync::Arc;
use std::sync::mpsc as std_mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

const GUARD: Duration = Duration::from_secs(5);

async fn server() -> Result<RawServer, Box<dyn std::error::Error + Send + Sync>> {
    let config = ServerConfig::new("TEST", "1", Keypair::generate()?)?;
    start_raw_server(config, Arc::new(AcceptAll)).await
}

async fn accept_one(
    server: &mut RawServer,
) -> Result<ServerConnection, Box<dyn std::error::Error + Send + Sync>> {
    tokio::time::timeout(GUARD, server.connections.recv())
        .await?
        .ok_or_else(|| "server did not accept the hub".into())
}

/// Dial `server` from `hub` expecting `pinned`, and carry its frames on a thread of the test's;
/// gives the hub's id of the connection too.
fn dial_with_id(
    hub: &Hub,
    server: &RawServer,
    pinned: PublicKey,
) -> Result<(ConnectionId, JoinHandle<TransportError>), TransportError> {
    let link: DialedLink = hub.dial(
        &format!("ws://{}/ws", server.addr),
        Some(pinned),
        NoAuth,
        GUARD,
    )?;
    Ok((link.connection_id(), std::thread::spawn(move || link.run())))
}

fn dial(
    hub: &Hub,
    server: &RawServer,
    pinned: PublicKey,
) -> Result<JoinHandle<TransportError>, TransportError> {
    dial_with_id(hub, server, pinned).map(|(_, pump)| pump)
}

struct Echo;

impl HubHandler for Echo {
    fn on_request(&mut self, ctx: &mut HubCtx<'_>, conn: ConnectionId, id: u32, payload: Vec<u8>) {
        let mut reply = b"reply:".to_vec();
        reply.extend_from_slice(&payload);
        ctx.respond(conn, id, reply).expect("respond");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dialed_server_is_answered_by_the_hub() -> TestResult {
    let mut server = server().await?;
    let key = Keypair::generate()?;
    let hub = Hub::start(HubConfig::new("TEST", "1", key.clone())?, NoAuth, Echo)?;
    let pump = dial(&hub, &server, server.key)?;

    let conn = accept_one(&mut server).await?;
    assert_eq!(conn.peer_key, key.public);
    let answer = tokio::time::timeout(
        GUARD,
        conn.handle.request(b"status".to_vec(), Priority::Normal),
    )
    .await??;
    assert_eq!(answer, b"reply:status");

    drop(conn);
    let ended = tokio::time::timeout(GUARD, tokio::task::spawn_blocking(move || pump.join()))
        .await??
        .map_err(|_| "pump thread panicked")?;
    assert_eq!(ended, TransportError::ConnectionLost);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_with_another_key_is_refused() -> TestResult {
    let server = server().await?;
    let hub = Hub::start(
        HubConfig::new("TEST", "1", Keypair::generate()?)?,
        NoAuth,
        Echo,
    )?;
    let pump = dial(&hub, &server, Keypair::generate()?.public)?;

    let ended = tokio::time::timeout(GUARD, tokio::task::spawn_blocking(move || pump.join()))
        .await??
        .map_err(|_| "pump thread panicked")?;
    assert_eq!(ended, TransportError::ConnectionLost);
    Ok(())
}

/// Hands every request to `jobs`, for a worker thread to answer through a [`HubHandle`].
struct Defer {
    jobs: std_mpsc::Sender<(ConnectionId, u32)>,
}

impl HubHandler for Defer {
    fn on_request(&mut self, _ctx: &mut HubCtx<'_>, conn: ConnectionId, id: u32, _p: Vec<u8>) {
        self.jobs.send((conn, id)).expect("worker gone");
    }
}

/// Answers each job with `items` stream items of 1 KiB and a stream end, from its own thread.
fn worker(
    handle: HubHandle,
    jobs: std_mpsc::Receiver<(ConnectionId, u32)>,
    items: u8,
) -> JoinHandle<Result<(), TransportError>> {
    std::thread::spawn(move || {
        while let Ok((conn, id)) = jobs.recv() {
            for item in 0..items {
                handle.stream_item(conn, id, vec![item; 1024])?;
            }
            handle.stream_end(conn, id, None)?;
        }
        Ok(())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_thread_streams_an_answer_bigger_than_the_queue() -> TestResult {
    let mut server = server().await?;
    let key = Keypair::generate()?;
    let mut config = HubConfig::new("TEST", "1", key)?;
    config.limits.queue_capacity = 2;
    let (jobs, rx) = std_mpsc::channel();
    let hub = Hub::start(config, NoAuth, Defer { jobs })?;
    let work = worker(hub.handle(), rx, 50);
    let _pump = dial(&hub, &server, server.key)?;

    let conn = accept_one(&mut server).await?;
    let mut stream = conn
        .handle
        .request_stream(b"page".to_vec(), Priority::Stream);
    let mut got = Vec::new();
    while let Some(item) = tokio::time::timeout(GUARD, stream.next()).await? {
        got.push(item?);
    }
    assert_eq!(got.len(), 50);
    assert!(
        got.iter()
            .enumerate()
            .all(|(i, item)| item == &vec![i as u8; 1024])
    );

    drop(hub);
    let worked = tokio::task::spawn_blocking(move || work.join())
        .await?
        .map_err(|_| "worker panicked")?;
    assert_eq!(worked, Ok(()));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_for_a_closed_connection_is_refused() -> TestResult {
    let mut server = server().await?;
    let (jobs, rx) = std_mpsc::channel();
    let hub = Hub::start(
        HubConfig::new("TEST", "1", Keypair::generate()?)?,
        NoAuth,
        Defer { jobs },
    )?;
    let (dialed, pump) = dial_with_id(&hub, &server, server.key)?;
    let conn = accept_one(&mut server).await?;
    let asked = conn.handle.clone();
    tokio::spawn(async move { asked.request(b"late".to_vec(), Priority::Normal).await });
    let (closed, id) = tokio::task::spawn_blocking(move || rx.recv_timeout(GUARD)).await??;
    assert_eq!(closed, dialed);

    drop(conn);
    tokio::time::timeout(GUARD, tokio::task::spawn_blocking(move || pump.join()))
        .await??
        .map_err(|_| "pump thread panicked")?;
    let handle = hub.handle();
    let late = tokio::task::spawn_blocking(move || {
        // The hub notices the closed link on its own turn: give it until the guard.
        let until = std::time::Instant::now() + GUARD;
        loop {
            let answer = handle.respond(closed, id, b"late".to_vec());
            if answer != Ok(()) || std::time::Instant::now() > until {
                return (answer, handle);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .await?;
    assert_eq!(late.0, Err(TransportError::ConnectionLost));
    hub.shutdown();
    assert_eq!(
        late.1.respond(closed, id, b"late".to_vec()),
        Err(TransportError::Shutdown)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_application_can_end_a_dialed_link() -> TestResult {
    let mut server = server().await?;
    let hub = Hub::start(
        HubConfig::new("TEST", "1", Keypair::generate()?)?,
        NoAuth,
        Echo,
    )?;
    let link = hub.dial(
        &format!("ws://{}/ws", server.addr),
        Some(server.key),
        NoAuth,
        GUARD,
    )?;
    let closer = link.closer();
    let pump = std::thread::spawn(move || link.run());
    let conn = accept_one(&mut server).await?;

    closer.close();
    let ended = tokio::time::timeout(GUARD, tokio::task::spawn_blocking(move || pump.join()))
        .await??
        .map_err(|_| "pump thread panicked")?;
    assert_eq!(ended, TransportError::ConnectionLost);
    tokio::time::timeout(GUARD, conn.handle.closed()).await?;
    Ok(())
}
