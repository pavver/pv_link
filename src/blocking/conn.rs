//! Blocking `pv_link` connection handle, responder, shared session state and backpressure.

use super::io::io_loop;
use super::setup::{BlockingAuth, BlockingConfig, dial_and_setup};
use crate::connection::routing::Incoming;
use crate::connection::table::RequestTable;
use crate::connection::{CloseInfo, ConnectionId, ConnectionLimits, unclaimed};
use crate::crypto::{Keypair, PublicKey};
use crate::error::TransportError;
use crate::frame::{ChunkKind, CloseReason, ErrorCode, Message, Priority};
use parking_lot::{Condvar, Mutex, MutexGuard};
use pv_link_core::ids::Role;
use pv_link_core::mux::Push;
use pv_link_core::session::Session;
use pv_link_core::setup::Established;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Connection clock backed by `std::time::Instant` rather than `crate::runtime::Clock`,
/// because `runtime::Clock` depends on tokio's `Instant` on native targets.
#[derive(Debug, Clone, Copy)]
pub(super) struct BlockingClock {
    origin: Instant,
}

impl BlockingClock {
    pub(super) fn start() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    pub(super) fn now(&self) -> pv_link_core::Timestamp {
        pv_link_core::Timestamp::from_duration(self.origin.elapsed())
    }

    pub(super) fn until(&self, at: pv_link_core::Timestamp) -> Duration {
        let now = self.now();
        Duration::from_micros(at.as_micros().saturating_sub(now.as_micros()))
    }
}

type PendingSender = mpsc::SyncSender<Result<Vec<u8>, TransportError>>;

pub(super) struct Shared {
    pub(super) id: ConnectionId,
    pub(super) role: Role,
    pub(super) session: Mutex<Session>,
    pub(super) space: Condvar,
    pub(super) clock: BlockingClock,
    pub(super) max_message_size: usize,
    incoming_capacity: usize,
    table: Mutex<RequestTable<PendingSender>>,
    pub(super) inflight: Mutex<HashMap<u32, Priority>>,
    pub(super) incoming_tx: Mutex<Option<mpsc::SyncSender<(Incoming, BlockingResponder)>>>,
}

impl Shared {
    pub(super) fn new(
        id: ConnectionId,
        role: Role,
        session: Session,
        clock: BlockingClock,
        max_message_size: usize,
        incoming_capacity: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            role,
            session: Mutex::new(session),
            space: Condvar::new(),
            clock,
            max_message_size,
            incoming_capacity: incoming_capacity.max(1),
            table: Mutex::new(RequestTable::new(role)),
            inflight: Mutex::new(HashMap::new()),
            incoming_tx: Mutex::new(None),
        })
    }

    fn send(
        &self,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
        deadline: Option<Instant>,
    ) -> Result<(), TransportError> {
        let mut msg = Message {
            kind,
            priority,
            id,
            payload,
        };
        let mut session = self.session.lock();
        loop {
            match session.push(msg)? {
                Push::Queued => return Ok(()),
                Push::Full(back) => {
                    msg = back;
                    self.wait_for_space(&mut session, deadline)?;
                }
            }
        }
    }

    fn wait_for_space(
        &self,
        session: &mut MutexGuard<'_, Session>,
        deadline: Option<Instant>,
    ) -> Result<(), TransportError> {
        if !session.is_open() {
            return Err(TransportError::ConnectionLost);
        }
        match deadline {
            Some(dl) if self.space.wait_until(session, dl).timed_out() => {
                Err(TransportError::RequestTimeout)
            }
            Some(_) => Ok(()),
            None => {
                self.space.wait(session);
                Ok(())
            }
        }
    }

    pub(super) fn send_control(&self, kind: ChunkKind, id: u32, payload: &[u8]) {
        if let Err(e) = self.session.lock().send_control(kind, id, payload) {
            tracing::debug!(connection = %self.id, ?kind, id, error = %e, "failed to send control");
        }
    }

    pub(super) fn register(&self, tx: PendingSender) -> u32 {
        self.table.lock().register(tx)
    }

    pub(super) fn take_pending(&self, id: u32) -> Option<PendingSender> {
        self.table.lock().take(id)
    }

    fn fail_all(&self, err: TransportError) {
        let drained = self.table.lock().drain();
        for tx in drained {
            unclaimed(tx.try_send(Err(err.clone())), "pending request");
        }
    }

    pub(super) fn finish(&self) {
        {
            let mut session = self.session.lock();
            if !session.is_closed() {
                session.link_lost();
            }
        }
        self.space.notify_all();
        self.fail_all(TransportError::ConnectionLost);
        *self.incoming_tx.lock() = None;
    }

    fn request_priority(&self, id: u32) -> Priority {
        self.inflight
            .lock()
            .get(&id)
            .copied()
            .unwrap_or(Priority::Normal)
    }

    pub(super) fn take_priority(&self, id: u32) -> Priority {
        self.inflight.lock().remove(&id).unwrap_or(Priority::Normal)
    }

    fn send_error_best_effort(&self, id: u32, code: ErrorCode) {
        let priority = self.take_priority(id);
        if let Err(e) = self.send(ChunkKind::Error, priority, id, vec![code as u8], None) {
            tracing::debug!(connection = %self.id, id, ?code, error = %e, "failed to send error");
        }
    }
}

/// Removes a pending request on drop and sends `Cancel` if it had already been queued.
struct CancelGuard<'a> {
    shared: &'a Shared,
    id: u32,
    armed: bool,
    sent: bool,
}

impl Drop for CancelGuard<'_> {
    fn drop(&mut self) {
        if self.armed
            && self.shared.take_pending(self.id).is_some()
            && self.sent
            && self.shared.session.lock().is_open()
        {
            self.shared.send_control(ChunkKind::Cancel, self.id, &[]);
        }
    }
}

/// Cheap, cloneable handle for answering incoming peer requests on a [`BlockingConnection`].
#[derive(Clone)]
pub struct BlockingResponder {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for BlockingResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingResponder")
            .field("connection_id", &self.shared.id)
            .finish()
    }
}

impl BlockingResponder {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        Self { shared }
    }

    /// Send the single response to request `id`, blocking until queue space is available.
    pub fn respond(&self, id: u32, payload: Vec<u8>) -> Result<(), TransportError> {
        let priority = self.shared.take_priority(id);
        let res = self
            .shared
            .send(ChunkKind::Response, priority, id, payload, None);
        if let Err(TransportError::MessageTooLarge { .. }) = res {
            self.shared
                .send_error_best_effort(id, ErrorCode::MessageTooLarge);
        }
        res
    }

    /// Send one element of a streamed response to request `id`.
    pub fn stream_item(&self, id: u32, payload: Vec<u8>) -> Result<(), TransportError> {
        let priority = self.shared.request_priority(id);
        let res = self
            .shared
            .send(ChunkKind::StreamItem, priority, id, payload, None);
        if let Err(TransportError::MessageTooLarge { .. }) = res {
            self.shared.inflight.lock().remove(&id);
            self.shared
                .send_error_best_effort(id, ErrorCode::MessageTooLarge);
        }
        res
    }

    /// Finish the stream of request `id`; `error` is an opaque non-empty error payload.
    pub fn stream_end(&self, id: u32, error: Option<Vec<u8>>) -> Result<(), TransportError> {
        let priority = self.shared.take_priority(id);
        let payload = crate::connection::routing::stream_end_payload(error);
        self.shared
            .send(ChunkKind::StreamEnd, priority, id, payload, None)
    }

    /// Report a transport-level error for request `id`.
    pub fn send_error(&self, id: u32, code: ErrorCode) -> Result<(), TransportError> {
        let priority = self.shared.take_priority(id);
        self.shared
            .send(ChunkKind::Error, priority, id, vec![code as u8], None)
    }
}

/// Blocking `pv_link` connection (client or server) owning one session and its I/O thread.
///
/// Dropping the connection initiates a graceful close and joins the I/O thread.
pub struct BlockingConnection {
    pub(super) shared: Arc<Shared>,
    pub(super) peer_key: PublicKey,
    pub(super) auth_payload: Vec<u8>,
    pub(super) io_thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for BlockingConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockingConnection")
            .field("id", &self.shared.id)
            .field("peer_key", &self.peer_key)
            .finish_non_exhaustive()
    }
}

/// The builder of a connection's own thread: named after it, with `stack` bytes when given.
pub(super) fn connection_thread(id: ConnectionId, stack: Option<usize>) -> thread::Builder {
    let builder = thread::Builder::new().name(format!("pv-link-{id}"));
    match stack {
        Some(bytes) => builder.stack_size(bytes),
        None => builder,
    }
}

pub(super) fn build_shared(
    id: ConnectionId,
    role: Role,
    done: Established,
    limits: ConnectionLimits,
) -> (Arc<Shared>, PublicKey, Vec<u8>) {
    let clock = BlockingClock::start();
    let session = Session::new(
        done.tx,
        done.rx,
        limits.to_session_config(),
        done.peer_limits,
        clock.now(),
    );
    let shared = Shared::new(
        id,
        role,
        session,
        clock,
        limits.max_message_size,
        limits.incoming_capacity,
    );
    (shared, done.peer_key, done.payload)
}

impl BlockingConnection {
    /// Dial the server, run version exchange + Noise XX + auth + settings, and start the I/O thread.
    pub fn connect(
        config: BlockingConfig,
        keys: &Keypair,
        mut auth: impl BlockingAuth,
    ) -> Result<Self, TransportError> {
        let (ws, done) = dial_and_setup(&config, keys, &mut auth)?;
        let id = ConnectionId::next();
        let (shared, peer_key, auth_payload) = build_shared(id, Role::Dialer, done, config.limits);
        let io_shared = Arc::clone(&shared);
        let handle = connection_thread(id, config.thread_stack)
            .spawn(move || io_loop(io_shared, ws))
            .map_err(|e| TransportError::ConnectionFailed(format!("spawn io thread: {e}")))?;
        Ok(Self {
            shared,
            peer_key,
            auth_payload,
            io_thread: Mutex::new(Some(handle)),
        })
    }

    /// Process-unique identifier of this connection.
    pub fn id(&self) -> ConnectionId {
        self.shared.id
    }

    /// Static Noise public key of the peer.
    pub fn peer_key(&self) -> PublicKey {
        self.peer_key
    }

    /// Authentication payload returned by the server in `AuthDecision::Accepted`.
    pub fn auth_payload(&self) -> &[u8] {
        &self.auth_payload
    }

    /// Send a request and block until the response arrives or `timeout` elapses.
    ///
    /// On timeout, sends `Cancel` to the peer.
    pub fn request(
        &self,
        payload: Vec<u8>,
        priority: Priority,
        timeout: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        let deadline = Instant::now() + timeout;
        let (tx, rx) = mpsc::sync_channel(1);
        let id = self.shared.register(tx);
        let mut guard = CancelGuard {
            shared: &self.shared,
            id,
            armed: true,
            sent: false,
        };
        self.shared
            .send(ChunkKind::Request, priority, id, payload, Some(deadline))?;
        guard.sent = true;
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining) {
            Ok(result) => {
                guard.armed = false;
                result
            }
            Err(RecvTimeoutError::Timeout) => Err(TransportError::RequestTimeout),
            Err(RecvTimeoutError::Disconnected) => {
                guard.armed = false;
                Err(TransportError::ConnectionLost)
            }
        }
    }

    /// Send an uncorrelated event, blocking if the outgoing queue is full.
    pub fn send_event(&self, payload: Vec<u8>, priority: Priority) -> Result<(), TransportError> {
        self.shared
            .send(ChunkKind::Event, priority, 0, payload, None)
    }

    /// Subscribe to the peer's requests, upload bodies, cancellations and events.
    ///
    /// Any peer request arriving while no receiver is registered (or when its channel is full
    /// or dropped) is refused with `ErrorCode::Unavailable`.
    pub fn incoming(&self) -> mpsc::Receiver<(Incoming, BlockingResponder)> {
        let (tx, rx) = mpsc::sync_channel(self.shared.incoming_capacity);
        *self.shared.incoming_tx.lock() = Some(tx);
        rx
    }

    /// `true` while the connection is neither closing nor closed.
    pub fn is_open(&self) -> bool {
        self.shared.session.lock().is_open()
    }

    /// Why and by whom the connection closed, if known.
    pub fn close_info(&self) -> Option<CloseInfo> {
        self.shared.session.lock().close_info()
    }

    /// Most recent round-trip time measured from a heartbeat `Pong`.
    pub fn rtt(&self) -> Option<Duration> {
        self.shared.session.lock().rtt()
    }

    /// Gracefully close the connection (`CloseReason::Normal`) and wait for the I/O thread to exit.
    pub fn close(&self) {
        self.close_with_reason(CloseReason::Normal);
    }

    /// Gracefully close the connection with `reason` and wait for the I/O thread to exit.
    pub fn close_with_reason(&self, reason: CloseReason) {
        {
            let mut session = self.shared.session.lock();
            session.close(reason, self.shared.clock.now());
        }
        self.shared.space.notify_all();
        if let Some(handle) = self.io_thread.lock().take()
            && handle.thread().id() != thread::current().id()
            && handle.join().is_err()
        {
            tracing::warn!(connection = %self.shared.id, "blocking io thread panicked");
        }
    }
}

impl Drop for BlockingConnection {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::{ConnectionLimits, test_cipher_pair};

    fn tiny_shared() -> Arc<Shared> {
        let ((tx, rx), _) = test_cipher_pair();
        let clock = BlockingClock::start();
        let limits = ConnectionLimits {
            chunk_size: 64,
            max_message_size: 1024,
            max_partial_messages: 4,
            queue_capacity: 1,
            incoming_capacity: 4,
            flow_window: 0,
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_timeout: Duration::from_secs(10),
        };
        let session = Session::new(
            tx,
            rx,
            limits.to_session_config(),
            limits.to_limits(),
            clock.now(),
        );
        Shared::new(
            ConnectionId::next(),
            Role::Dialer,
            session,
            clock,
            limits.max_message_size,
            limits.incoming_capacity,
        )
    }

    #[test]
    fn send_backpressure_times_out_unblocks_and_fails_on_close() -> Result<(), TransportError> {
        let shared = tiny_shared();
        // Fill the single-slot Normal queue.
        shared.send(ChunkKind::Event, Priority::Normal, 0, b"one".to_vec(), None)?;

        // With a short deadline, a second send times out.
        let timed_out = shared.send(
            ChunkKind::Event,
            Priority::Normal,
            0,
            b"two".to_vec(),
            Some(Instant::now() + Duration::from_millis(20)),
        );
        assert_eq!(timed_out, Err(TransportError::RequestTimeout));

        // Without a deadline, send blocks until another thread drains a chunk and notifies.
        let drainer_shared = Arc::clone(&shared);
        let drainer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            let tx = drainer_shared
                .session
                .lock()
                .poll_transmit(drainer_shared.clock.now())
                .expect("poll transmit");
            assert!(tx.is_some());
            drainer_shared.space.notify_all();
        });
        shared.send(ChunkKind::Event, Priority::Normal, 0, b"two".to_vec(), None)?;
        drainer.join().expect("drainer thread");

        // Once closed, a full queue fails immediately with ConnectionLost.
        shared.finish();
        let after_close = shared.send(
            ChunkKind::Event,
            Priority::Normal,
            0,
            b"three".to_vec(),
            None,
        );
        assert_eq!(after_close, Err(TransportError::ConnectionLost));
        Ok(())
    }
}
