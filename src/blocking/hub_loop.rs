//! Event loop and per-connection session state driven by the single [`Hub`](super::Hub) thread.

use super::accept::{ActiveHandshake, BlockingAcceptAuth, HandshakeProgress, HubConfig};
use super::conn::BlockingClock;
use super::hub::{HubCtx, HubHandler, offer_answer};
use super::io::{fire_session_timeout, flush_deferred_into, queue_refusal_msg};
use super::pushed::{
    FramePop, FrameSink, HubCommand, HubInboxState, WaitingConn, send_sink_message,
};
use crate::connection::routing::{MessageRoute, TooLargeRoute, route_message, route_too_large};
use crate::connection::{ConnectionId, ConnectionLimits};
use crate::error::TransportError;
use crate::frame::{ChunkKind, ErrorCode, Message, Priority};
use pv_link_core::ids::Role;
use pv_link_core::link::LinkMessage;
use pv_link_core::session::{Event, Session, Transmit};
use pv_link_core::setup::Established;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

pub(super) struct HubSession {
    pub(super) id: ConnectionId,
    pub(super) session: Session,
    /// Our side of this connection: picks which request ids are the peer's.
    role: Role,
    sink: Box<dyn FrameSink>,
    pub(super) deferred: VecDeque<Message>,
    pub(super) inflight: HashMap<u32, Priority>,
}

impl HubSession {
    pub(super) fn new(
        id: ConnectionId,
        role: Role,
        sink: Box<dyn FrameSink>,
        done: Established,
        limits: &ConnectionLimits,
        now: pv_link_core::Timestamp,
    ) -> Self {
        let session = Session::new(
            done.tx,
            done.rx,
            limits.to_session_config(),
            done.peer_limits,
            now,
        );
        Self {
            id,
            session,
            role,
            sink,
            deferred: VecDeque::new(),
            inflight: HashMap::new(),
        }
    }

    pub(super) fn request_priority(&self, id: u32) -> Priority {
        self.inflight.get(&id).copied().unwrap_or(Priority::Normal)
    }

    pub(super) fn take_priority(&mut self, id: u32) -> Priority {
        self.inflight.remove(&id).unwrap_or(Priority::Normal)
    }

    pub(super) fn push_nonblocking(
        &mut self,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        crate::connection::push_nonblocking(&mut self.session, kind, priority, id, payload)
    }

    /// Queue a message, or hand its payload back (`Ok(Some)`) when the queue has no room.
    pub(super) fn offer(
        &mut self,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        crate::connection::offer_message(&mut self.session, kind, priority, id, payload)
    }

    /// Flush deferred refusals and ready chunks; returns `false` when the connection has ended.
    fn flush_transmits(&mut self, now: pv_link_core::Timestamp) -> bool {
        loop {
            flush_deferred_into(&mut self.session, self.id, &mut self.deferred);
            match self.session.poll_transmit(now) {
                Ok(Some(item)) => {
                    if !self.send_transmit(item) {
                        return false;
                    }
                }
                Ok(None) => return !self.session.is_closed(),
                Err(e) => {
                    tracing::warn!(connection = %self.id, error = %e, "encrypt failed");
                    return false;
                }
            }
        }
    }

    fn send_transmit(&mut self, item: Transmit) -> bool {
        match item {
            Transmit::Chunk { bytes, .. } => {
                if send_sink_message(&*self.sink, LinkMessage::Binary(bytes)).is_err() {
                    self.session.link_lost();
                    return false;
                }
                true
            }
            Transmit::Last(bytes) => {
                if send_sink_message(&*self.sink, LinkMessage::Binary(bytes)).is_err() {
                    tracing::debug!(connection = %self.id, "failed to send close");
                }
                false
            }
        }
    }
}

struct HubLoop<'a, A, H> {
    config: &'a HubConfig,
    inbox: Arc<HubInboxState>,
    clock: BlockingClock,
    auth: A,
    handler: H,
    waiting: VecDeque<WaitingConn>,
    active_handshake: Option<ActiveHandshake<'a>>,
    sessions: HashMap<ConnectionId, HubSession>,
    commands: VecDeque<HubCommand>,
    wake_deadline: Option<Instant>,
}

pub(super) fn hub_loop<A: BlockingAcceptAuth, H: HubHandler>(
    config: HubConfig,
    inbox: Arc<HubInboxState>,
    auth: A,
    handler: H,
) {
    let mut state = HubLoop {
        config: &config,
        inbox,
        clock: BlockingClock::start(),
        auth,
        handler,
        waiting: VecDeque::new(),
        active_handshake: None,
        sessions: HashMap::new(),
        commands: VecDeque::new(),
        wake_deadline: None,
    };
    state.run();
    state.close_all();
}

impl<A: BlockingAcceptAuth, H: HubHandler> HubLoop<'_, A, H> {
    fn run(&mut self) {
        while !self.inbox.is_shutdown() {
            self.inbox.drain_accepted(&mut self.waiting);
            self.prune_disconnected_waiting();
            self.drive_handshakes();
            self.apply_commands();
            self.poll_sessions();
            self.fire_wake();
            self.flush_and_reap();
            if self.wait_next() {
                break;
            }
        }
    }

    fn prune_disconnected_waiting(&mut self) {
        let mut kept = VecDeque::with_capacity(self.waiting.len());
        while let Some(conn) = self.waiting.pop_front() {
            if self.inbox.is_disconnected(conn.id) {
                conn.sink.close();
                self.inbox.drop_connection(conn.id, true);
            } else {
                kept.push_back(conn);
            }
        }
        self.waiting = kept;
    }

    fn drive_handshakes(&mut self) {
        loop {
            let mut hs = match self.active_handshake.take() {
                Some(hs) => hs,
                None => {
                    let Some(next) = self.waiting.pop_front() else {
                        break;
                    };
                    let deadline = Instant::now() + self.config.handshake_timeout;
                    ActiveHandshake::new(next.id, next.sink, next.dial, self.config, deadline)
                }
            };
            match hs.advance(&self.inbox, &mut self.auth, Instant::now()) {
                HandshakeProgress::Waiting => {
                    self.active_handshake = Some(hs);
                    break;
                }
                HandshakeProgress::Done(done) => self.on_handshake_done(hs, done),
                HandshakeProgress::Failed(err) => self.on_handshake_failed(hs, err),
            }
        }
    }

    fn on_handshake_done(&mut self, hs: ActiveHandshake<'_>, done: Established) {
        self.inbox.finish_handshake_ok();
        let peer_key = done.peer_key;
        let auth_payload = done.payload.clone();
        let role = hs.role();
        let session = HubSession::new(
            hs.id,
            role,
            hs.sink,
            done,
            &self.config.limits,
            self.clock.now(),
        );
        self.sessions.insert(hs.id, session);
        let mut ctx = HubCtx {
            sessions: &mut self.sessions,
            clock: self.clock,
            wake_deadline: &mut self.wake_deadline,
        };
        self.handler
            .on_open(&mut ctx, hs.id, &peer_key, &auth_payload);
    }

    fn on_handshake_failed(&mut self, hs: ActiveHandshake<'_>, err: TransportError) {
        tracing::debug!(connection = %hs.id, error = %err, "hub handshake failed");
        hs.sink.close();
        self.inbox.drop_connection(hs.id, true);
    }

    fn apply_commands(&mut self) {
        self.inbox.drain_commands(&mut self.commands);
        while let Some(cmd) = self.commands.pop_front() {
            match cmd {
                HubCommand::Answer {
                    conn,
                    id,
                    kind,
                    payload,
                    done,
                } => {
                    let outcome = match self.sessions.get_mut(&conn) {
                        Some(session) => offer_answer(session, id, kind, payload),
                        None => Err(TransportError::ConnectionLost),
                    };
                    if done.send(outcome).is_err() {
                        tracing::debug!(connection = %conn, "answer's sender stopped waiting");
                    }
                }
                HubCommand::BroadcastEvent { payload, priority } => {
                    self.broadcast(&payload, priority);
                }
            }
        }
    }

    fn broadcast(&mut self, payload: &[u8], priority: Priority) {
        for session in self.sessions.values_mut() {
            if let Err(e) =
                session.push_nonblocking(ChunkKind::Event, priority, 0, payload.to_vec())
            {
                tracing::debug!(
                    connection = %session.id,
                    error = %e,
                    "broadcast event skipped for connection"
                );
            }
        }
    }

    fn poll_sessions(&mut self) {
        let ids: Vec<ConnectionId> = self.sessions.keys().copied().collect();
        for id in ids {
            let events = self.drain_session_inbox(id);
            self.dispatch_events(id, events);
            self.check_session_timeout(id);
        }
    }

    fn drain_session_inbox(&mut self, id: ConnectionId) -> Vec<Event> {
        let mut events = Vec::new();
        let Some(conn) = self.sessions.get_mut(&id) else {
            return events;
        };
        loop {
            match self.inbox.pop_frame(id) {
                FramePop::Frame(msg) => {
                    if let Err(e) = conn.session.on_message(msg, self.clock.now()) {
                        tracing::warn!(connection = %id, error = %e, "protocol error");
                    }
                    while let Some(ev) = conn.session.poll_event() {
                        events.push(ev);
                    }
                }
                FramePop::Disconnected => {
                    conn.session.link_lost();
                    break;
                }
                FramePop::Empty => break,
            }
        }
        events
    }

    fn dispatch_events(&mut self, id: ConnectionId, events: Vec<Event>) {
        for event in events {
            match event {
                Event::Message(msg) => self.dispatch_message(id, msg),
                Event::TooLarge { kind, id: req_id } => {
                    if let Some(conn) = self.sessions.get_mut(&id)
                        && route_too_large(kind, req_id, conn.role) == TooLargeRoute::Refuse
                    {
                        let priority = conn.take_priority(req_id);
                        queue_refusal_msg(
                            id,
                            req_id,
                            priority,
                            ErrorCode::MessageTooLarge,
                            &mut conn.deferred,
                        );
                    }
                }
                Event::Rtt(_) | Event::Closed(_) => {}
            }
        }
    }

    fn dispatch_message(&mut self, conn_id: ConnectionId, msg: Message) {
        let Message {
            kind,
            priority,
            id: req_id,
            payload,
        } = msg;
        let Some(role) = self.sessions.get(&conn_id).map(|conn| conn.role) else {
            return;
        };
        match route_message(kind, req_id, role) {
            MessageRoute::PeerRequest => {
                if let Some(conn) = self.sessions.get_mut(&conn_id) {
                    conn.inflight.insert(req_id, priority);
                }
                let mut ctx = HubCtx {
                    sessions: &mut self.sessions,
                    clock: self.clock,
                    wake_deadline: &mut self.wake_deadline,
                };
                self.handler.on_request(&mut ctx, conn_id, req_id, payload);
            }
            MessageRoute::Event => {
                let mut ctx = HubCtx {
                    sessions: &mut self.sessions,
                    clock: self.clock,
                    wake_deadline: &mut self.wake_deadline,
                };
                self.handler.on_event(&mut ctx, conn_id, payload);
            }
            MessageRoute::PeerBody => {
                if let Some(conn) = self.sessions.get_mut(&conn_id) {
                    let prio = conn.take_priority(req_id);
                    queue_refusal_msg(
                        conn_id,
                        req_id,
                        prio,
                        ErrorCode::Unavailable,
                        &mut conn.deferred,
                    );
                }
            }
            MessageRoute::PeerCancel => {
                if let Some(conn) = self.sessions.get_mut(&conn_id) {
                    conn.inflight.remove(&req_id);
                }
            }
            MessageRoute::PeerBodyEnd
            | MessageRoute::AnswerStreamItem
            | MessageRoute::AnswerTerminal
            | MessageRoute::Ignore => {}
        }
    }

    fn check_session_timeout(&mut self, id: ConnectionId) {
        let Some(conn) = self.sessions.get_mut(&id) else {
            return;
        };
        if let Some(next) = conn.session.next_timeout()
            && self.clock.until(next).is_zero()
        {
            fire_session_timeout(&mut conn.session, id, self.clock.now());
        }
    }

    fn fire_wake(&mut self) {
        let Some(dl) = self.wake_deadline else {
            return;
        };
        if Instant::now() < dl {
            return;
        }
        self.wake_deadline = None;
        let mut ctx = HubCtx {
            sessions: &mut self.sessions,
            clock: self.clock,
            wake_deadline: &mut self.wake_deadline,
        };
        self.handler.on_wake(&mut ctx);
    }

    fn flush_and_reap(&mut self) {
        loop {
            let now = self.clock.now();
            let mut closed = Vec::new();
            for (&id, conn) in &mut self.sessions {
                if !conn.flush_transmits(now) {
                    closed.push(id);
                }
            }
            if closed.is_empty() {
                break;
            }
            for id in closed {
                if let Some(conn) = self.sessions.remove(&id) {
                    self.finish_session(id, conn);
                }
            }
        }
    }

    fn finish_session(&mut self, id: ConnectionId, conn: HubSession) {
        conn.sink.close();
        self.inbox.drop_connection(id, false);
        let mut ctx = HubCtx {
            sessions: &mut self.sessions,
            clock: self.clock,
            wake_deadline: &mut self.wake_deadline,
        };
        self.handler.on_close(&mut ctx, id);
    }

    fn earliest_deadline(&self) -> Option<Instant> {
        let now = Instant::now();
        let mut earliest = self.wake_deadline;
        if let Some(hs) = &self.active_handshake {
            earliest = min_instant(earliest, hs.deadline);
        }
        for conn in self.sessions.values() {
            if let Some(ts) = conn.session.next_timeout() {
                earliest = min_instant(earliest, now + self.clock.until(ts));
            }
        }
        earliest
    }

    fn wait_next(&self) -> bool {
        let active_hs = self.active_handshake.as_ref().map(|h| h.id);
        let established: Vec<ConnectionId> = self.sessions.keys().copied().collect();
        let waiting: Vec<ConnectionId> = self.waiting.iter().map(|w| w.id).collect();
        let deadline = self.earliest_deadline();
        self.inbox
            .wait_for_work(active_hs, &established, &waiting, deadline)
    }

    fn close_all(&mut self) {
        self.inbox.drain_accepted(&mut self.waiting);
        if let Some(hs) = self.active_handshake.take() {
            hs.sink.close();
            self.inbox.drop_connection(hs.id, true);
        }
        while let Some(w) = self.waiting.pop_front() {
            w.sink.close();
            self.inbox.drop_connection(w.id, true);
        }
        let sessions: Vec<_> = self.sessions.drain().collect();
        for (id, conn) in sessions {
            self.finish_session(id, conn);
        }
    }
}

fn min_instant(a: Option<Instant>, b: Instant) -> Option<Instant> {
    Some(match a {
        Some(prev) => prev.min(b),
        None => b,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NoAuth;
    use crate::connection::test_cipher_pair;
    use crate::crypto::Keypair;
    use crate::frame::CloseReason;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct FailingSink {
        sends: Arc<AtomicUsize>,
    }

    impl FrameSink for FailingSink {
        fn send_binary(&self, _bytes: &[u8]) -> std::io::Result<()> {
            self.sends.fetch_add(1, Ordering::SeqCst);
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "sink closed",
            ))
        }
        fn send_text(&self, _text: &str) -> std::io::Result<()> {
            Ok(())
        }
        fn close(&self) {}
    }

    #[derive(Default)]
    struct RecordingHandler {
        requests: Vec<(ConnectionId, u32, Vec<u8>)>,
        events: Vec<(ConnectionId, Vec<u8>)>,
        wakes: usize,
    }

    impl HubHandler for RecordingHandler {
        fn on_request(
            &mut self,
            _ctx: &mut HubCtx<'_>,
            conn: ConnectionId,
            id: u32,
            payload: Vec<u8>,
        ) {
            self.requests.push((conn, id, payload));
        }

        fn on_event(&mut self, _ctx: &mut HubCtx<'_>, conn: ConnectionId, payload: Vec<u8>) {
            self.events.push((conn, payload));
        }

        fn on_wake(&mut self, _ctx: &mut HubCtx<'_>) {
            self.wakes += 1;
        }
    }

    fn make_session(
        sink: Box<dyn FrameSink>,
        clock: BlockingClock,
    ) -> Result<(ConnectionId, HubSession), TransportError> {
        let ((tx, rx), _) = test_cipher_pair();
        let limits = ConnectionLimits {
            chunk_size: 64,
            max_message_size: 256,
            max_partial_messages: 4,
            queue_capacity: 8,
            incoming_capacity: 4,
            flow_window: 0,
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_timeout: Duration::from_secs(10),
        };
        let done = Established {
            peer_key: Keypair::generate()?.public,
            payload: Vec::new(),
            peer_limits: limits.to_limits(),
            tx,
            rx,
        };
        let id = ConnectionId::next();
        Ok((
            id,
            HubSession::new(id, Role::Acceptor, sink, done, &limits, clock.now()),
        ))
    }

    fn make_failing_session()
    -> Result<(BlockingClock, Arc<AtomicUsize>, HubSession), TransportError> {
        let clock = BlockingClock::start();
        let sends = Arc::new(AtomicUsize::new(0));
        let sink = Box::new(FailingSink {
            sends: Arc::clone(&sends),
        });
        let (_id, session) = make_session(sink, clock)?;
        Ok((clock, sends, session))
    }

    fn make_loop(
        config: &HubConfig,
    ) -> Result<(ConnectionId, HubLoop<'_, NoAuth, RecordingHandler>), TransportError> {
        let clock = BlockingClock::start();
        let sink = Box::new(FailingSink {
            sends: Arc::new(AtomicUsize::new(0)),
        });
        let (id, session) = make_session(sink, clock)?;
        let inbox = HubInboxState::new(4, 2, 8);
        let state = HubLoop {
            config,
            inbox,
            clock,
            auth: NoAuth,
            handler: RecordingHandler::default(),
            waiting: VecDeque::new(),
            active_handshake: None,
            sessions: HashMap::from([(id, session)]),
            commands: VecDeque::new(),
            wake_deadline: None,
        };
        Ok((id, state))
    }

    #[test]
    fn flush_transmits_marks_link_lost_when_chunk_sink_fails() -> Result<(), TransportError> {
        let (clock, sends, mut session) = make_failing_session()?;
        session.push_nonblocking(ChunkKind::Event, Priority::Normal, 0, b"hi".to_vec())?;

        assert!(!session.flush_transmits(clock.now()));
        assert_eq!(sends.load(Ordering::SeqCst), 1);
        assert!(session.session.is_closed());
        Ok(())
    }

    #[test]
    fn flush_transmits_returns_false_when_close_sink_fails() -> Result<(), TransportError> {
        let (clock, sends, mut session) = make_failing_session()?;
        session.session.close(CloseReason::Normal, clock.now());

        assert!(!session.flush_transmits(clock.now()));
        assert_eq!(sends.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn dispatch_events_refuses_oversized_request_and_drops_oversized_event()
    -> Result<(), TransportError> {
        let cfg = HubConfig::new("APP", "1", Keypair::generate()?)?;
        let (id, mut state) = make_loop(&cfg)?;
        state
            .sessions
            .get_mut(&id)
            .expect("session")
            .inflight
            .insert(1, Priority::RealTime);

        state.dispatch_events(
            id,
            vec![
                Event::TooLarge {
                    kind: ChunkKind::Request,
                    id: 1,
                },
                Event::TooLarge {
                    kind: ChunkKind::Event,
                    id: 0,
                },
                Event::Rtt(Duration::from_millis(5)),
                Event::Closed(None),
            ],
        );

        let conn = &state.sessions[&id];
        assert!(conn.inflight.is_empty());
        assert_eq!(conn.deferred.len(), 1);
        let refusal = &conn.deferred[0];
        assert_eq!(refusal.kind, ChunkKind::Error);
        assert_eq!(refusal.priority, Priority::RealTime);
        assert_eq!(refusal.id, 1);
        assert_eq!(refusal.payload, vec![ErrorCode::MessageTooLarge as u8]);
        Ok(())
    }

    #[test]
    fn dispatch_message_handles_request_event_body_cancel_and_ignored_kinds()
    -> Result<(), TransportError> {
        let cfg = HubConfig::new("APP", "1", Keypair::generate()?)?;
        let (id, mut state) = make_loop(&cfg)?;

        // Peer request records inflight priority and invokes on_request.
        state.dispatch_message(
            id,
            Message {
                kind: ChunkKind::Request,
                priority: Priority::RealTime,
                id: 1,
                payload: b"req-1".to_vec(),
            },
        );
        assert_eq!(state.handler.requests, vec![(id, 1, b"req-1".to_vec())]);
        assert_eq!(
            state.sessions[&id].inflight.get(&1),
            Some(&Priority::RealTime)
        );

        // Peer upload body removes inflight entry and queues Unavailable refusal with its priority.
        state.dispatch_message(
            id,
            Message {
                kind: ChunkKind::StreamItem,
                priority: Priority::Normal,
                id: 1,
                payload: b"body".to_vec(),
            },
        );
        assert!(!state.sessions[&id].inflight.contains_key(&1));
        assert_eq!(state.sessions[&id].deferred.len(), 1);
        assert_eq!(
            state.sessions[&id].deferred[0].payload,
            vec![ErrorCode::Unavailable as u8]
        );
        assert_eq!(state.sessions[&id].deferred[0].priority, Priority::RealTime);

        // Peer cancel drops the inflight entry without queueing any refusal.
        state.dispatch_message(
            id,
            Message {
                kind: ChunkKind::Request,
                priority: Priority::Bulk,
                id: 3,
                payload: b"req-3".to_vec(),
            },
        );
        assert_eq!(state.sessions[&id].inflight.get(&3), Some(&Priority::Bulk));
        state.dispatch_message(
            id,
            Message {
                kind: ChunkKind::Cancel,
                priority: Priority::Normal,
                id: 3,
                payload: Vec::new(),
            },
        );
        assert!(!state.sessions[&id].inflight.contains_key(&3));
        assert_eq!(state.sessions[&id].deferred.len(), 1);

        // Peer event invokes on_event; PeerBodyEnd is ignored without error or refusal.
        state.dispatch_message(
            id,
            Message {
                kind: ChunkKind::Event,
                priority: Priority::Normal,
                id: 0,
                payload: b"ev".to_vec(),
            },
        );
        state.dispatch_message(
            id,
            Message {
                kind: ChunkKind::StreamEnd,
                priority: Priority::Normal,
                id: 1,
                payload: Vec::new(),
            },
        );
        assert_eq!(state.handler.events, vec![(id, b"ev".to_vec())]);
        assert_eq!(state.sessions[&id].deferred.len(), 1);
        Ok(())
    }

    #[test]
    fn fire_wake_waits_until_deadline_passes() -> Result<(), TransportError> {
        let cfg = HubConfig::new("APP", "1", Keypair::generate()?)?;
        let (_id, mut state) = make_loop(&cfg)?;

        state.wake_deadline = Some(Instant::now() + Duration::from_secs(60));
        state.fire_wake();
        assert_eq!(state.handler.wakes, 0);
        assert!(state.wake_deadline.is_some());

        let past = Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        state.wake_deadline = Some(past);
        state.fire_wake();
        assert_eq!(state.handler.wakes, 1);
        assert!(state.wake_deadline.is_none());
        Ok(())
    }

    #[test]
    fn earliest_deadline_places_session_timeout_in_the_future() -> Result<(), TransportError> {
        let cfg = HubConfig::new("APP", "1", Keypair::generate()?)?;
        let (_id, state) = make_loop(&cfg)?;

        let before = Instant::now();
        let deadline = state.earliest_deadline().expect("session timeout deadline");
        assert!(
            deadline >= before + Duration::from_secs(1),
            "expected future session timeout deadline, got {deadline:?} vs {before:?}"
        );
        Ok(())
    }

    #[test]
    fn wait_next_returns_false_on_work_and_true_on_shutdown() -> Result<(), TransportError> {
        let cfg = HubConfig::new("APP", "1", Keypair::generate()?)?;
        let (_id, state) = make_loop(&cfg)?;

        state.inbox.push_command(HubCommand::BroadcastEvent {
            payload: b"ping".to_vec(),
            priority: Priority::Normal,
        })?;
        assert!(!state.wait_next());

        state.inbox.request_shutdown();
        assert!(state.wait_next());
        Ok(())
    }
}
