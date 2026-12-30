//! Single-thread blocking server hub driving all accepted connections, serialized handshakes,
//! timers and application callbacks without spawning a thread per connection.

use super::accept::{BlockingAcceptAuth, HubConfig};
use super::conn::{BlockingClock, join_thread, named_thread};
use super::hub_loop::{HubSession, hub_loop};
use super::io::queue_refusal_msg;
use super::pushed::{FrameFeeder, FrameSink, HubCommand, HubInboxState};
use crate::connection::ConnectionId;
use crate::connection::routing::stream_end_payload;
use crate::crypto::PublicKey;
use crate::error::TransportError;
use crate::frame::{ChunkKind, CloseReason, ErrorCode, Priority};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Instant;

/// Synchronous callback interface run on the single [`Hub`] thread.
///
/// Implementations must not block, because every accepted connection shares this thread.
/// Peer upload body frames (`StreamItem` on a peer request) are not delivered to this trait and
/// are refused with [`ErrorCode::Unavailable`].
pub trait HubHandler: Send {
    /// Called once a connection finishes setup and authentication.
    fn on_open(
        &mut self,
        _ctx: &mut HubCtx<'_>,
        _conn: ConnectionId,
        _peer_key: &PublicKey,
        _auth_payload: &[u8],
    ) {
    }

    /// Called when a peer sends a request.
    fn on_request(
        &mut self,
        _ctx: &mut HubCtx<'_>,
        _conn: ConnectionId,
        _id: u32,
        _payload: Vec<u8>,
    ) {
    }

    /// Called when a peer sends an uncorrelated event.
    fn on_event(&mut self, _ctx: &mut HubCtx<'_>, _conn: ConnectionId, _payload: Vec<u8>) {}

    /// Called once when an established connection closes or its link is lost.
    fn on_close(&mut self, _ctx: &mut HubCtx<'_>, _conn: ConnectionId) {}

    /// Called when the deadline requested via [`HubCtx::wake_at`] has passed.
    fn on_wake(&mut self, _ctx: &mut HubCtx<'_>) {}
}

/// Non-blocking context passed to [`HubHandler`] callbacks on the hub thread.
pub struct HubCtx<'a> {
    pub(super) sessions: &'a mut HashMap<ConnectionId, HubSession>,
    pub(super) clock: BlockingClock,
    pub(super) wake_deadline: &'a mut Option<Instant>,
}

impl HubCtx<'_> {
    /// Send the single response to request `id` without blocking.
    ///
    /// Returns [`TransportError::BufferFull`] when the connection's queue is full.
    pub fn respond(
        &mut self,
        conn: ConnectionId,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.send_answer(conn, id, ChunkKind::Response, true, payload)
    }

    /// Send one element of a streamed response to request `id` without blocking.
    pub fn stream_item(
        &mut self,
        conn: ConnectionId,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.send_answer(conn, id, ChunkKind::StreamItem, false, payload)
    }

    fn send_answer(
        &mut self,
        conn: ConnectionId,
        id: u32,
        kind: ChunkKind,
        terminal: bool,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        let session = self.session_mut(conn)?;
        let priority = session.request_priority(id);
        let res = session.push_nonblocking(kind, priority, id, payload);
        finish_answer(session, id, terminal, res)
    }

    /// Finish the stream of request `id`; `error` is an opaque non-empty error payload.
    pub fn stream_end(
        &mut self,
        conn: ConnectionId,
        id: u32,
        error: Option<Vec<u8>>,
    ) -> Result<(), TransportError> {
        let session = self.session_mut(conn)?;
        let priority = session.request_priority(id);
        let payload = stream_end_payload(error);
        let res = session.push_nonblocking(ChunkKind::StreamEnd, priority, id, payload);
        if res.is_ok() {
            session.inflight.remove(&id);
        }
        res
    }

    /// Report a transport-level error for request `id`.
    pub fn send_error(
        &mut self,
        conn: ConnectionId,
        id: u32,
        code: ErrorCode,
    ) -> Result<(), TransportError> {
        let session = self.session_mut(conn)?;
        let priority = session.request_priority(id);
        let res = session.push_nonblocking(ChunkKind::Error, priority, id, vec![code as u8]);
        if res.is_ok() {
            session.inflight.remove(&id);
        }
        res
    }

    /// Send an uncorrelated event to `conn` without blocking.
    pub fn send_event(
        &mut self,
        conn: ConnectionId,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        let session = self.session_mut(conn)?;
        session.push_nonblocking(ChunkKind::Event, priority, 0, payload)
    }

    /// Initiate a graceful close (`CloseReason::Normal`) on `conn`.
    pub fn close(&mut self, conn: ConnectionId) -> Result<(), TransportError> {
        let now = self.clock.now();
        let session = self.session_mut(conn)?;
        session.session.close(CloseReason::Normal, now);
        Ok(())
    }

    /// Schedule [`HubHandler::on_wake`] to run at or after `instant`.
    ///
    /// Replaces any previously scheduled wake deadline.
    pub fn wake_at(&mut self, instant: Instant) {
        *self.wake_deadline = Some(instant);
    }

    fn session_mut(&mut self, conn: ConnectionId) -> Result<&mut HubSession, TransportError> {
        self.sessions
            .get_mut(&conn)
            .ok_or(TransportError::ConnectionLost)
    }
}

fn finish_answer(
    session: &mut HubSession,
    id: u32,
    terminal: bool,
    res: Result<(), TransportError>,
) -> Result<(), TransportError> {
    match &res {
        Ok(()) if terminal => {
            session.inflight.remove(&id);
        }
        Err(TransportError::MessageTooLarge { .. }) => {
            let priority = session.take_priority(id);
            queue_refusal_msg(
                session.id,
                id,
                priority,
                ErrorCode::MessageTooLarge,
                &mut session.deferred,
            );
        }
        _ => {}
    }
    res
}

/// Cloneable cross-thread handle for broadcasting events through a running [`Hub`].
#[derive(Clone)]
pub struct HubHandle {
    inbox: Arc<HubInboxState>,
}

impl std::fmt::Debug for HubHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubHandle").finish_non_exhaustive()
    }
}

impl HubHandle {
    /// Queue an event to be sent to every established connection on the hub.
    ///
    /// Never blocks; returns [`TransportError::BufferFull`] if the command queue is full or
    /// [`TransportError::Shutdown`] after the hub has stopped.
    pub fn broadcast_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.inbox
            .push_command(HubCommand::BroadcastEvent { payload, priority })
    }
}

/// Single-thread blocking server hub owning all accepted connections and their handshake queue.
///
/// Dropping the hub signals shutdown and joins the hub thread.
pub struct Hub {
    inbox: Arc<HubInboxState>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub").finish_non_exhaustive()
    }
}

impl Hub {
    /// Validate `config` and spawn the single hub thread driving handshakes, sessions and timers.
    pub fn start(
        config: HubConfig,
        auth: impl BlockingAcceptAuth + 'static,
        handler: impl HubHandler + 'static,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        let inbox = HubInboxState::new(
            config.max_connections,
            config.max_waiting_handshakes,
            config.incoming_frame_capacity,
        );
        let loop_inbox = Arc::clone(&inbox);
        let builder = named_thread("pv-link-hub", config.thread_stack);
        let handle = builder
            .spawn(move || hub_loop(config, loop_inbox, auth, handler))
            .map_err(|e| TransportError::ConnectionFailed(format!("spawn hub thread: {e}")))?;
        Ok(Self {
            inbox,
            thread: Mutex::new(Some(handle)),
        })
    }

    /// Accept a peer whose WebSocket frames are pushed from outside (e.g. ESP-IDF `httpd`).
    ///
    /// Non-blocking. Returns [`TransportError::BufferFull`] when `max_connections` or
    /// `max_waiting_handshakes` has been reached, or [`TransportError::Shutdown`] once stopped.
    pub fn accept(&self, sink: Box<dyn FrameSink>) -> Result<FrameFeeder, TransportError> {
        self.inbox.accept(sink)
    }

    /// Return a cloneable [`HubHandle`] for broadcasting events from other threads.
    pub fn handle(&self) -> HubHandle {
        HubHandle {
            inbox: Arc::clone(&self.inbox),
        }
    }

    /// Signal the hub thread to stop, close all connections and wait for the thread to exit.
    pub fn shutdown(&self) {
        self.inbox.request_shutdown();
        join_thread(&self.thread, "hub");
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NoAuth;
    use crate::connection::{ConnectionLimits, test_cipher_pair};
    use crate::crypto::Keypair;
    use pv_link_core::setup::Established;
    use std::time::Duration;

    struct NullSink;
    impl FrameSink for NullSink {
        fn send_binary(&self, _bytes: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn send_text(&self, _text: &str) -> std::io::Result<()> {
            Ok(())
        }
        fn close(&self) {}
    }

    fn make_session(queue_capacity: usize, max_message_size: usize) -> (ConnectionId, HubSession) {
        let ((tx, rx), _) = test_cipher_pair();
        let clock = BlockingClock::start();
        let limits = ConnectionLimits {
            chunk_size: 64,
            max_message_size,
            max_partial_messages: 4,
            queue_capacity,
            incoming_capacity: 4,
            flow_window: 0,
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_timeout: Duration::from_secs(10),
        };
        let done = Established {
            peer_key: Keypair::generate().expect("key").public,
            payload: Vec::new(),
            peer_limits: limits.to_limits(),
            tx,
            rx,
        };
        let id = ConnectionId::next();
        let hs = HubSession::new(id, Box::new(NullSink), done, &limits, clock.now());
        (id, hs)
    }

    #[test]
    fn hub_ctx_returns_buffer_full_too_large_and_connection_lost() -> Result<(), TransportError> {
        let clock = BlockingClock::start();
        let (id, session) = make_session(1, 64);
        let mut sessions = HashMap::from([(id, session)]);
        let mut wake = None;
        let mut ctx = HubCtx {
            sessions: &mut sessions,
            clock,
            wake_deadline: &mut wake,
        };

        let unknown = ConnectionId::next();
        assert_eq!(ctx.close(unknown), Err(TransportError::ConnectionLost));

        assert_eq!(
            ctx.respond(id, 1, vec![0u8; 100]),
            Err(TransportError::MessageTooLarge { max: 64 })
        );
        assert_eq!(ctx.sessions[&id].deferred.len(), 1);

        ctx.send_event(id, b"one".to_vec(), Priority::Normal)?;
        assert_eq!(
            ctx.send_event(id, b"two".to_vec(), Priority::Normal),
            Err(TransportError::BufferFull)
        );
        Ok(())
    }

    #[test]
    fn handle_and_accept_return_shutdown_after_hub_stops() -> Result<(), TransportError> {
        struct Noop;
        impl HubHandler for Noop {}

        let key = Keypair::generate()?;
        let cfg = HubConfig::new("APP", "1", key)?;
        let hub = Hub::start(cfg, NoAuth, Noop)?;
        let handle = hub.handle();
        assert!(format!("{hub:?}").contains("Hub"));
        assert!(format!("{handle:?}").contains("HubHandle"));

        hub.shutdown();
        assert_eq!(
            handle.broadcast_event(b"x".to_vec(), Priority::Normal),
            Err(TransportError::Shutdown)
        );
        assert_eq!(
            hub.accept(Box::new(NullSink)).unwrap_err(),
            TransportError::Shutdown
        );
        Ok(())
    }

    #[test]
    fn finish_answer_clears_inflight_only_on_terminal_response() -> Result<(), TransportError> {
        let clock = BlockingClock::start();
        let (id, mut session) = make_session(8, 256);
        session.inflight.insert(7, Priority::RealTime);
        let mut sessions = HashMap::from([(id, session)]);
        let mut wake = None;
        let mut ctx = HubCtx {
            sessions: &mut sessions,
            clock,
            wake_deadline: &mut wake,
        };

        ctx.stream_item(id, 7, b"part".to_vec())?;
        assert_eq!(
            ctx.sessions[&id].inflight.get(&7),
            Some(&Priority::RealTime)
        );
        assert_eq!(ctx.sessions[&id].request_priority(7), Priority::RealTime);

        ctx.respond(id, 7, b"final".to_vec())?;
        assert!(!ctx.sessions[&id].inflight.contains_key(&7));
        assert_eq!(ctx.sessions[&id].request_priority(7), Priority::Normal);
        Ok(())
    }
}
