//! Pushed-frame sink, non-blocking feeder, and shared wake inbox for the blocking [`Hub`](super::Hub).

use super::setup::BlockingAuth;
use crate::connection::ConnectionId;
use crate::crypto::PublicKey;
use crate::error::TransportError;
use crate::frame::{ChunkKind, Priority};
use parking_lot::{Condvar, Mutex};
use pv_link_core::link::LinkMessage;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::mpsc::SyncSender;
use std::time::Instant;

/// Maximum queued cross-thread commands (e.g. `broadcast_event`) waiting for the hub thread.
const MAX_HUB_COMMANDS: usize = 64;

/// Outbound WebSocket sink implemented by an external host (such as ESP-IDF `httpd`).
///
/// Methods are called on the single [`Hub`](super::Hub) thread and must not block: a slow or
/// blocking sink stalls every connection on the hub.
pub trait FrameSink: Send + Sync {
    /// Send a binary WebSocket frame to the peer.
    fn send_binary(&self, bytes: &[u8]) -> std::io::Result<()>;

    /// Send a text WebSocket frame to the peer (used for the initial version exchange).
    fn send_text(&self, text: &str) -> std::io::Result<()>;

    /// Close the underlying WebSocket session.
    fn close(&self);
}

/// Write one [`LinkMessage`] to a [`FrameSink`], mapping I/O failures to `ConnectionLost`.
pub(super) fn send_sink_message(
    sink: &dyn FrameSink,
    msg: LinkMessage,
) -> Result<(), TransportError> {
    let res = match msg {
        LinkMessage::Binary(bytes) => sink.send_binary(&bytes),
        LinkMessage::Text(text) => sink.send_text(&text),
    };
    res.map_err(|e| {
        tracing::debug!(error = %e, "pushed frame sink write failed");
        TransportError::ConnectionLost
    })
}

/// Result of a non-blocking pop from one connection's inbound queue.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum FramePop {
    /// Next queued frame from the peer.
    Frame(LinkMessage),
    /// Queue is currently empty and the peer is still connected.
    Empty,
    /// Queue is empty and the feeder signalled disconnect (or was dropped).
    Disconnected,
}

/// Cross-thread command delivered to the hub loop.
pub(super) enum HubCommand {
    /// Queue an answer to request `id` of `conn`; `done` learns the outcome, `Ok(Some)`
    /// handing the payload back when the connection's queue had no room.
    Answer {
        conn: ConnectionId,
        id: u32,
        kind: ChunkKind,
        payload: Vec<u8>,
        done: SyncSender<Result<Option<Vec<u8>>, TransportError>>,
    },
    /// Send an uncorrelated event to every established connection.
    BroadcastEvent {
        payload: Vec<u8>,
        priority: Priority,
    },
}

/// Newly accepted link waiting in line for its handshake turn.
pub(super) struct WaitingConn {
    pub(super) id: ConnectionId,
    pub(super) sink: Box<dyn FrameSink>,
    /// Set for a connection the hub dialed: the hub leads its setup as the client.
    pub(super) dial: Option<Dial>,
}

/// How the hub leads the setup of a connection it dialed.
pub(super) struct Dial {
    pub(super) pinned_server_key: Option<PublicKey>,
    pub(super) auth: Box<dyn BlockingAuth + Send>,
}

struct ConnInbox {
    items: VecDeque<LinkMessage>,
    capacity: usize,
    disconnected: bool,
}

impl ConnInbox {
    fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            items: VecDeque::with_capacity(cap.min(16)),
            capacity: cap,
            disconnected: false,
        }
    }

    fn has_activity(&self) -> bool {
        !self.items.is_empty() || self.disconnected
    }
}

struct HubInbox {
    queues: HashMap<ConnectionId, ConnInbox>,
    accepted: VecDeque<WaitingConn>,
    commands: VecDeque<HubCommand>,
    total_connections: usize,
    pending_handshakes: usize,
    max_connections: usize,
    max_waiting_handshakes: usize,
    frame_capacity: usize,
    shutdown: bool,
}

impl HubInbox {
    fn can_accept(&self) -> Result<(), TransportError> {
        if self.shutdown {
            return Err(TransportError::Shutdown);
        }
        let max_handshakes = self.max_waiting_handshakes.saturating_add(1);
        if self.total_connections >= self.max_connections
            || self.pending_handshakes >= max_handshakes
        {
            return Err(TransportError::BufferFull);
        }
        Ok(())
    }

    fn has_work(
        &self,
        active_handshake: Option<ConnectionId>,
        established: &[ConnectionId],
        waiting: &[ConnectionId],
    ) -> bool {
        if self.shutdown || !self.accepted.is_empty() || !self.commands.is_empty() {
            return true;
        }
        if let Some(id) = active_handshake
            && self.queues.get(&id).is_none_or(ConnInbox::has_activity)
        {
            return true;
        }
        if established
            .iter()
            .any(|id| self.queues.get(id).is_none_or(ConnInbox::has_activity))
        {
            return true;
        }
        waiting
            .iter()
            .any(|id| self.queues.get(id).is_none_or(|q| q.disconnected))
    }
}

/// Shared mutex + condvar inbox waking the single hub thread on frames, accepts and commands.
pub(super) struct HubInboxState {
    inbox: Mutex<HubInbox>,
    ready: Condvar,
}

impl HubInboxState {
    pub(super) fn new(
        max_connections: usize,
        max_waiting_handshakes: usize,
        frame_capacity: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            inbox: Mutex::new(HubInbox {
                queues: HashMap::new(),
                accepted: VecDeque::new(),
                commands: VecDeque::new(),
                total_connections: 0,
                pending_handshakes: 0,
                max_connections,
                max_waiting_handshakes,
                frame_capacity: frame_capacity.max(1),
                shutdown: false,
            }),
            ready: Condvar::new(),
        })
    }

    pub(super) fn accept(
        self: &Arc<Self>,
        sink: Box<dyn FrameSink>,
    ) -> Result<FrameFeeder, TransportError> {
        self.enqueue(sink, None)
    }

    /// Queue a connection the hub dialed; its setup runs as the client, per `dial`.
    pub(super) fn accept_dialed(
        self: &Arc<Self>,
        sink: Box<dyn FrameSink>,
        dial: Dial,
    ) -> Result<FrameFeeder, TransportError> {
        self.enqueue(sink, Some(dial))
    }

    fn enqueue(
        self: &Arc<Self>,
        sink: Box<dyn FrameSink>,
        dial: Option<Dial>,
    ) -> Result<FrameFeeder, TransportError> {
        let mut inbox = self.inbox.lock();
        inbox.can_accept()?;
        let id = ConnectionId::next();
        let cap = inbox.frame_capacity;
        inbox.queues.insert(id, ConnInbox::new(cap));
        inbox.total_connections += 1;
        inbox.pending_handshakes += 1;
        inbox.accepted.push_back(WaitingConn { id, sink, dial });
        self.ready.notify_one();
        Ok(FrameFeeder {
            guard: Arc::new(FeederGuard {
                state: Arc::clone(self),
                id,
            }),
        })
    }

    fn push_frame(&self, id: ConnectionId, msg: LinkMessage) -> Result<(), TransportError> {
        match self.offer_frame(id, msg)? {
            None => Ok(()),
            Some(_) => Err(TransportError::BufferFull),
        }
    }

    /// Queue `msg`, or hand it back (`Ok(Some)`) when the connection's queue is full.
    fn offer_frame(
        &self,
        id: ConnectionId,
        msg: LinkMessage,
    ) -> Result<Option<LinkMessage>, TransportError> {
        let mut inbox = self.inbox.lock();
        let Some(q) = inbox.queues.get_mut(&id) else {
            return Err(TransportError::ConnectionLost);
        };
        if q.disconnected {
            return Err(TransportError::ConnectionLost);
        }
        if q.items.len() >= q.capacity {
            return Ok(Some(msg));
        }
        q.items.push_back(msg);
        self.ready.notify_one();
        Ok(None)
    }

    fn mark_disconnected(&self, id: ConnectionId) {
        let mut inbox = self.inbox.lock();
        if let Some(q) = inbox.queues.get_mut(&id)
            && !q.disconnected
        {
            q.disconnected = true;
            self.ready.notify_one();
        }
    }

    pub(super) fn push_command(&self, cmd: HubCommand) -> Result<(), TransportError> {
        match self.offer_command(cmd, |cmd| cmd)? {
            None => Ok(()),
            Some(_) => Err(TransportError::BufferFull),
        }
    }

    /// Queue the command `make` builds from `item`, or hand `item` back (`Ok(Some)`) when the
    /// command queue is full.
    pub(super) fn offer_command<T>(
        &self,
        item: T,
        make: impl FnOnce(T) -> HubCommand,
    ) -> Result<Option<T>, TransportError> {
        let mut inbox = self.inbox.lock();
        if inbox.shutdown {
            return Err(TransportError::Shutdown);
        }
        if inbox.commands.len() >= MAX_HUB_COMMANDS {
            return Ok(Some(item));
        }
        inbox.commands.push_back(make(item));
        self.ready.notify_one();
        Ok(None)
    }

    pub(super) fn request_shutdown(&self) {
        let mut inbox = self.inbox.lock();
        if !inbox.shutdown {
            inbox.shutdown = true;
            self.ready.notify_all();
        }
    }

    pub(super) fn is_shutdown(&self) -> bool {
        self.inbox.lock().shutdown
    }

    pub(super) fn pop_frame(&self, id: ConnectionId) -> FramePop {
        let mut inbox = self.inbox.lock();
        let Some(q) = inbox.queues.get_mut(&id) else {
            return FramePop::Disconnected;
        };
        if let Some(msg) = q.items.pop_front() {
            FramePop::Frame(msg)
        } else if q.disconnected {
            FramePop::Disconnected
        } else {
            FramePop::Empty
        }
    }

    pub(super) fn is_disconnected(&self, id: ConnectionId) -> bool {
        self.inbox
            .lock()
            .queues
            .get(&id)
            .is_none_or(|q| q.disconnected)
    }

    pub(super) fn drain_accepted(&self, out: &mut VecDeque<WaitingConn>) {
        let mut inbox = self.inbox.lock();
        out.append(&mut inbox.accepted);
    }

    pub(super) fn drain_commands(&self, out: &mut VecDeque<HubCommand>) {
        let mut inbox = self.inbox.lock();
        out.append(&mut inbox.commands);
    }

    pub(super) fn finish_handshake_ok(&self) {
        let mut inbox = self.inbox.lock();
        inbox.pending_handshakes = inbox.pending_handshakes.saturating_sub(1);
    }

    pub(super) fn drop_connection(&self, id: ConnectionId, was_handshake: bool) {
        let mut inbox = self.inbox.lock();
        inbox.queues.remove(&id);
        inbox.total_connections = inbox.total_connections.saturating_sub(1);
        if was_handshake {
            inbox.pending_handshakes = inbox.pending_handshakes.saturating_sub(1);
        }
    }

    /// Sleep until work arrives or `deadline` elapses; returns `true` if shutdown was requested.
    pub(super) fn wait_for_work(
        &self,
        active_handshake: Option<ConnectionId>,
        established: &[ConnectionId],
        waiting: &[ConnectionId],
        deadline: Option<Instant>,
    ) -> bool {
        let mut inbox = self.inbox.lock();
        while !inbox.has_work(active_handshake, established, waiting) {
            match deadline {
                Some(dl) => {
                    if self.ready.wait_until(&mut inbox, dl).timed_out() {
                        break;
                    }
                }
                None => self.ready.wait(&mut inbox),
            }
        }
        inbox.shutdown
    }
}

struct FeederGuard {
    state: Arc<HubInboxState>,
    id: ConnectionId,
}

impl Drop for FeederGuard {
    fn drop(&mut self) {
        self.state.mark_disconnected(self.id);
    }
}

/// Non-blocking inbound frame feeder for a connection accepted by [`Hub`](super::Hub).
///
/// Cheap to clone and `Send + Sync`. Dropping the last clone automatically marks the link
/// disconnected.
#[derive(Clone)]
pub struct FrameFeeder {
    guard: Arc<FeederGuard>,
}

impl std::fmt::Debug for FrameFeeder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameFeeder")
            .field("connection_id", &self.guard.id)
            .finish()
    }
}

impl FrameFeeder {
    /// Enqueue one received binary WebSocket frame without blocking.
    ///
    /// Returns [`TransportError::BufferFull`] when the bounded queue is full, or
    /// [`TransportError::ConnectionLost`] once disconnected.
    pub fn feed(&self, bytes: Vec<u8>) -> Result<(), TransportError> {
        self.guard
            .state
            .push_frame(self.guard.id, LinkMessage::Binary(bytes))
    }

    /// Enqueue one received text WebSocket frame without blocking (used for version exchange).
    ///
    /// Returns [`TransportError::BufferFull`] when the bounded queue is full, or
    /// [`TransportError::ConnectionLost`] once disconnected.
    pub fn feed_text(&self, text: String) -> Result<(), TransportError> {
        self.guard
            .state
            .push_frame(self.guard.id, LinkMessage::Text(text))
    }

    pub(super) fn connection_id(&self) -> ConnectionId {
        self.guard.id
    }

    /// Queue one received frame, or hand it back (`Ok(Some)`) when the queue is full.
    pub(super) fn offer(&self, msg: LinkMessage) -> Result<Option<LinkMessage>, TransportError> {
        self.guard.state.offer_frame(self.guard.id, msg)
    }

    /// Signal that the underlying WebSocket closed. Never blocks.
    pub fn disconnected(&self) {
        self.guard.state.mark_disconnected(self.guard.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    struct TestSinkState {
        sent: Mutex<Vec<LinkMessage>>,
        fail_writes: AtomicBool,
        closed: AtomicUsize,
    }

    struct TestSink {
        state: Arc<TestSinkState>,
    }

    impl TestSink {
        fn new() -> (Box<Self>, Arc<TestSinkState>) {
            let state = Arc::new(TestSinkState {
                sent: Mutex::new(Vec::new()),
                fail_writes: AtomicBool::new(false),
                closed: AtomicUsize::new(0),
            });
            let sink = Box::new(Self {
                state: Arc::clone(&state),
            });
            (sink, state)
        }

        fn record(&self, msg: LinkMessage) -> std::io::Result<()> {
            if self.state.fail_writes.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "sink broken",
                ));
            }
            self.state.sent.lock().push(msg);
            Ok(())
        }
    }

    impl FrameSink for TestSink {
        fn send_binary(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.record(LinkMessage::Binary(bytes.to_vec()))
        }

        fn send_text(&self, text: &str) -> std::io::Result<()> {
            self.record(LinkMessage::Text(text.to_string()))
        }

        fn close(&self) {
            self.state.closed.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn feeder_round_trip_buffer_full_and_disconnect() -> Result<(), TransportError> {
        let inbox = HubInboxState::new(4, 2, 2);
        let (sink, _) = TestSink::new();
        let feeder = inbox.accept(sink)?;
        let mut accepted = VecDeque::new();
        inbox.drain_accepted(&mut accepted);
        let id = accepted.pop_front().expect("accepted").id;

        assert!(format!("{feeder:?}").contains("FrameFeeder"));
        assert_eq!(inbox.pop_frame(id), FramePop::Empty);

        feeder.feed_text("APP 1 t2".into())?;
        feeder.feed(vec![1, 2, 3])?;
        assert_eq!(feeder.feed(vec![4]), Err(TransportError::BufferFull));

        feeder.disconnected();
        assert_eq!(feeder.feed(vec![5]), Err(TransportError::ConnectionLost));

        // Queued frames drain before Disconnected is reported.
        assert_eq!(
            inbox.pop_frame(id),
            FramePop::Frame(LinkMessage::Text("APP 1 t2".into()))
        );
        assert_eq!(
            inbox.pop_frame(id),
            FramePop::Frame(LinkMessage::Binary(vec![1, 2, 3]))
        );
        assert_eq!(inbox.pop_frame(id), FramePop::Disconnected);
        Ok(())
    }

    #[test]
    fn dropping_last_feeder_wakes_hub_wait() -> Result<(), TransportError> {
        let inbox = HubInboxState::new(4, 2, 2);
        let (sink, _) = TestSink::new();
        let feeder = inbox.accept(sink)?;
        let mut accepted = VecDeque::new();
        inbox.drain_accepted(&mut accepted);
        let id = accepted.pop_front().expect("accepted").id;

        let clone = feeder.clone();
        let waiter_inbox = Arc::clone(&inbox);
        let t = std::thread::spawn(move || {
            waiter_inbox.wait_for_work(
                Some(id),
                &[],
                &[],
                Some(Instant::now() + Duration::from_secs(2)),
            );
            waiter_inbox.pop_frame(id)
        });
        std::thread::sleep(Duration::from_millis(15));
        drop(feeder);
        drop(clone);

        assert_eq!(t.join().expect("waiter"), FramePop::Disconnected);
        Ok(())
    }

    #[test]
    fn send_sink_message_maps_errors() -> Result<(), TransportError> {
        let (sink, state) = TestSink::new();
        send_sink_message(&*sink, LinkMessage::Text("PROTOCOL_ACCEPTED".into()))?;
        send_sink_message(&*sink, LinkMessage::Binary(vec![0xAA]))?;
        assert_eq!(
            *state.sent.lock(),
            vec![
                LinkMessage::Text("PROTOCOL_ACCEPTED".into()),
                LinkMessage::Binary(vec![0xAA]),
            ]
        );

        state.fail_writes.store(true, Ordering::SeqCst);
        assert_eq!(
            send_sink_message(&*sink, LinkMessage::Binary(vec![0xBB])),
            Err(TransportError::ConnectionLost)
        );
        assert_eq!(
            send_sink_message(&*sink, LinkMessage::Text("x".into())),
            Err(TransportError::ConnectionLost)
        );
        Ok(())
    }

    #[test]
    fn is_shutdown_and_is_disconnected_reflect_state() -> Result<(), TransportError> {
        let inbox = HubInboxState::new(4, 2, 2);
        let (sink, _) = TestSink::new();
        let feeder = inbox.accept(sink)?;
        let mut accepted = VecDeque::new();
        inbox.drain_accepted(&mut accepted);
        let id = accepted.pop_front().expect("accepted").id;

        assert!(!inbox.is_shutdown());
        assert!(!inbox.is_disconnected(id));

        feeder.disconnected();
        assert!(inbox.is_disconnected(id));

        inbox.request_shutdown();
        assert!(inbox.is_shutdown());
        Ok(())
    }
}
