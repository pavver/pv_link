//! Dedicated I/O thread and inbound event dispatch for [`BlockingConnection`](super::BlockingConnection).

use super::conn::{BlockingResponder, Shared};
use super::ws::WsStream;
use crate::connection::routing::{
    Incoming, MessageRoute, TooLargeRoute, refusal, route_message, route_too_large,
};
use crate::connection::unclaimed;
use crate::error::TransportError;
use crate::frame::{ChunkKind, ErrorCode, Message};
use pv_link_core::ids::Role;
use pv_link_core::link::LinkMessage;
use pv_link_core::mux::Push;
use pv_link_core::session::{Event, Transmit};
use std::collections::VecDeque;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

/// Upper bound on each link `recv` wait so outgoing sends and `close()` wake promptly
/// without needing `mio` or a separate wake pipe.
const IO_POLL_TICK: Duration = Duration::from_millis(10);

/// Bound on queued local error refusals waiting for send-queue room.
const MAX_DEFERRED_REFUSALS: usize = 64;

pub(super) fn io_loop(shared: Arc<Shared>, mut ws: WsStream<TcpStream>) {
    let mut deferred: VecDeque<Message> = VecDeque::new();
    loop {
        if !flush_transmits(&shared, &mut ws, &mut deferred) {
            break;
        }
        let Some(next) = shared.session.lock().next_timeout() else {
            break;
        };
        let wait = shared.clock.until(next);
        if wait.is_zero() {
            fire_timeout(&shared);
            continue;
        }
        if !poll_inbound(&shared, &mut ws, wait.min(IO_POLL_TICK), &mut deferred) {
            break;
        }
    }
    ws.close();
    shared.finish();
}

fn poll_inbound(
    shared: &Arc<Shared>,
    ws: &mut WsStream<TcpStream>,
    timeout: Duration,
    deferred: &mut VecDeque<Message>,
) -> bool {
    match ws.recv(timeout) {
        Ok(Some(msg)) => {
            let events = ingest_message(shared, msg);
            dispatch_events(shared, events, deferred);
            true
        }
        Ok(None) => {
            fire_timeout(shared);
            true
        }
        Err(e) => {
            tracing::debug!(connection = %shared.id, error = %e, "blocking link recv ended");
            false
        }
    }
}

fn ingest_message(shared: &Shared, msg: LinkMessage) -> Vec<Event> {
    let mut session = shared.session.lock();
    if let Err(e) = session.on_message(msg, shared.clock.now()) {
        tracing::warn!(connection = %shared.id, error = %e, "protocol error");
    }
    std::iter::from_fn(|| session.poll_event()).collect()
}

/// Flush deferred local error frames and all ready `Session::poll_transmit` chunks.
/// Returns `false` when the loop should exit.
fn flush_transmits(
    shared: &Shared,
    ws: &mut WsStream<TcpStream>,
    deferred: &mut VecDeque<Message>,
) -> bool {
    loop {
        flush_deferred(shared, deferred);
        let (tx, closed) = {
            let mut session = shared.session.lock();
            let tx = session.poll_transmit(shared.clock.now());
            (tx, session.is_closed())
        };
        match tx {
            Ok(Some(item)) => {
                if !send_transmit(shared, ws, item) {
                    return false;
                }
            }
            Ok(None) => return !closed,
            Err(e) => {
                tracing::warn!(connection = %shared.id, error = %e, "encrypt failed");
                return false;
            }
        }
    }
}

fn send_transmit(shared: &Shared, ws: &mut WsStream<TcpStream>, item: Transmit) -> bool {
    match item {
        Transmit::Chunk { bytes, freed } => {
            if freed {
                shared.space.notify_all();
            }
            if let Err(e) = ws.send_message(&LinkMessage::Binary(bytes)) {
                tracing::debug!(connection = %shared.id, error = %e, "blocking link write failed");
                return false;
            }
            true
        }
        Transmit::Last(bytes) => {
            if let Err(e) = ws.send_message(&LinkMessage::Binary(bytes)) {
                tracing::debug!(connection = %shared.id, error = %e, "failed to send close");
            }
            false
        }
    }
}

fn flush_deferred(shared: &Shared, deferred: &mut VecDeque<Message>) {
    let mut session = shared.session.lock();
    flush_deferred_into(&mut session, shared.id, deferred);
}

/// Push deferred local refusal frames into `session` until empty or full.
pub(super) fn flush_deferred_into(
    session: &mut pv_link_core::session::Session,
    id: crate::connection::ConnectionId,
    deferred: &mut VecDeque<Message>,
) {
    while let Some(msg) = deferred.pop_front() {
        match session.push(msg) {
            Ok(Push::Queued) => {}
            Ok(Push::Full(back)) => {
                deferred.push_front(back);
                break;
            }
            Err(e) => {
                tracing::debug!(connection = %id, error = %e, "dropping deferred refusals");
                deferred.clear();
                break;
            }
        }
    }
}

fn fire_timeout(shared: &Shared) {
    let mut session = shared.session.lock();
    fire_session_timeout(&mut session, shared.id, shared.clock.now());
}

/// Fire any elapsed session deadline and trace-log a timeout close.
pub(super) fn fire_session_timeout(
    session: &mut pv_link_core::session::Session,
    id: crate::connection::ConnectionId,
    now: pv_link_core::Timestamp,
) {
    session.on_timeout(now);
    while let Some(event) = session.poll_event() {
        if let Event::Closed(Some(info)) = event {
            tracing::debug!(connection = %id, ?info, "session closed on timeout");
        }
    }
}

fn dispatch_events(shared: &Arc<Shared>, events: Vec<Event>, deferred: &mut VecDeque<Message>) {
    let responder = BlockingResponder::new(Arc::clone(shared));
    for event in events {
        match event {
            Event::Message(msg) => dispatch_message(shared, &responder, msg, deferred),
            Event::TooLarge { kind, id } => dispatch_too_large(shared, kind, id, deferred),
            Event::Rtt(_) => {}
            Event::Closed(Some(info)) if info.by_peer => {
                tracing::debug!(connection = %shared.id, reason = ?info.reason, "peer closed");
            }
            Event::Closed(_) => {}
        }
    }
}

fn dispatch_message(
    shared: &Arc<Shared>,
    responder: &BlockingResponder,
    msg: Message,
    deferred: &mut VecDeque<Message>,
) {
    let Message {
        kind,
        priority,
        id,
        payload,
    } = msg;
    match route_message(kind, id, Role::Dialer) {
        MessageRoute::Event => {
            deliver_non_request(
                shared,
                Incoming::Event { priority, payload },
                responder,
                "event",
            );
        }
        MessageRoute::PeerRequest => {
            handle_peer_request(shared, responder, id, priority, payload, deferred);
        }
        MessageRoute::PeerBody => {
            deliver_non_request(shared, Incoming::Body { id, payload }, responder, "body");
        }
        MessageRoute::PeerBodyEnd => {
            let error = (!payload.is_empty()).then_some(payload);
            deliver_non_request(
                shared,
                Incoming::BodyEnd { id, error },
                responder,
                "body end",
            );
        }
        MessageRoute::PeerCancel => {
            shared.inflight.lock().remove(&id);
            deliver_non_request(shared, Incoming::Cancel { id }, responder, "cancel");
        }
        MessageRoute::AnswerTerminal => deliver_answer(shared, kind, id, payload),
        MessageRoute::AnswerStreamItem | MessageRoute::Ignore => {
            tracing::debug!(connection = %shared.id, ?kind, id, "ignoring unexpected message");
        }
    }
}

fn handle_peer_request(
    shared: &Shared,
    responder: &BlockingResponder,
    id: u32,
    priority: crate::frame::Priority,
    payload: Vec<u8>,
    deferred: &mut VecDeque<Message>,
) {
    shared.inflight.lock().insert(id, priority);
    let item = Incoming::Request {
        id,
        priority,
        payload,
    };
    if !try_deliver_incoming(shared, item, responder) {
        queue_refusal(shared, id, ErrorCode::Unavailable, deferred);
    }
}

fn deliver_answer(shared: &Shared, kind: ChunkKind, id: u32, payload: Vec<u8>) {
    let Some(tx) = shared.take_pending(id) else {
        return;
    };
    let result = match kind {
        ChunkKind::Response => Ok(payload),
        ChunkKind::Error => Err(refusal(&payload, shared.max_message_size)),
        ChunkKind::StreamEnd => Err(TransportError::Protocol(
            "stream end for a single request".into(),
        )),
        _ => Err(TransportError::Protocol("unexpected answer kind".into())),
    };
    unclaimed(tx.try_send(result), "blocking response");
}

fn dispatch_too_large(shared: &Shared, kind: ChunkKind, id: u32, deferred: &mut VecDeque<Message>) {
    match route_too_large(kind, id, Role::Dialer) {
        TooLargeRoute::FailAndCancel => {
            if let Some(tx) = shared.take_pending(id) {
                shared.send_control(ChunkKind::Cancel, id, &[]);
                let err = TransportError::MessageTooLarge {
                    max: shared.max_message_size,
                };
                unclaimed(tx.try_send(Err(err)), "oversized response");
            }
        }
        TooLargeRoute::Refuse => {
            queue_refusal(shared, id, ErrorCode::MessageTooLarge, deferred);
        }
        TooLargeRoute::Drop => {
            tracing::debug!(connection = %shared.id, ?kind, id, "dropping oversized message");
        }
    }
}

fn deliver_non_request(
    shared: &Shared,
    item: Incoming,
    responder: &BlockingResponder,
    what: &'static str,
) {
    let tx = shared.incoming_tx.lock().clone();
    match tx {
        Some(tx) => match tx.try_send((item, responder.clone())) {
            Ok(()) => {}
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                tracing::debug!(connection = %shared.id, what, "incoming channel full, dropping");
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                tracing::trace!(connection = %shared.id, what, "incoming receiver gone, dropping");
            }
        },
        None => {
            tracing::trace!(connection = %shared.id, what, "no incoming subscriber, dropping");
        }
    }
}

fn try_deliver_incoming(shared: &Shared, item: Incoming, responder: &BlockingResponder) -> bool {
    let tx = shared.incoming_tx.lock().clone();
    match tx {
        Some(tx) => tx.try_send((item, responder.clone())).is_ok(),
        None => false,
    }
}

fn queue_refusal(shared: &Shared, id: u32, code: ErrorCode, deferred: &mut VecDeque<Message>) {
    let priority = shared.take_priority(id);
    queue_refusal_msg(shared.id, id, priority, code, deferred);
}

/// Queue a local `Error` refusal frame onto `deferred`, bounded by `MAX_DEFERRED_REFUSALS`.
pub(super) fn queue_refusal_msg(
    conn_id: crate::connection::ConnectionId,
    req_id: u32,
    priority: crate::frame::Priority,
    code: ErrorCode,
    deferred: &mut VecDeque<Message>,
) {
    if deferred.len() >= MAX_DEFERRED_REFUSALS {
        tracing::debug!(connection = %conn_id, id = req_id, ?code, "deferred refusal queue full");
        return;
    }
    deferred.push_back(Message {
        kind: ChunkKind::Error,
        priority,
        id: req_id,
        payload: vec![code as u8],
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::conn::BlockingClock;
    use crate::connection::{ConnectionId, ConnectionLimits, test_cipher_pair};
    use crate::frame::Priority;
    use pv_link_core::session::Session;
    use std::sync::mpsc;

    fn blocking_test_pair(
        local_max_message: usize,
    ) -> Result<(Arc<Shared>, Session), TransportError> {
        let ((tx, rx), (peer_tx, peer_rx)) = test_cipher_pair();
        let clock = BlockingClock::start();
        let local_limits = ConnectionLimits {
            chunk_size: 64,
            max_message_size: local_max_message,
            max_partial_messages: 8,
            queue_capacity: 16,
            incoming_capacity: 8,
            flow_window: 0,
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_timeout: Duration::from_secs(10),
        };
        let remote_limits = ConnectionLimits {
            max_message_size: 4096,
            ..local_limits
        };
        let local = Session::new(
            tx,
            rx,
            local_limits.to_session_config(),
            remote_limits.to_limits(),
            clock.now(),
        );
        let remote = Session::new(
            peer_tx,
            peer_rx,
            remote_limits.to_session_config(),
            // Remote intentionally ignores local's smaller max_message_size to exercise TooLarge.
            remote_limits.to_limits(),
            clock.now(),
        );
        let shared = Shared::new(
            ConnectionId::next(),
            local,
            clock,
            local_limits.max_message_size,
            local_limits.incoming_capacity,
        );
        Ok((shared, remote))
    }

    fn deliver_remote_to_local(
        shared: &Arc<Shared>,
        remote: &mut Session,
        deferred: &mut VecDeque<Message>,
    ) -> Result<(), TransportError> {
        while let Some(Transmit::Chunk { bytes, .. }) = remote.poll_transmit(shared.clock.now())? {
            let events = ingest_message(shared, LinkMessage::Binary(bytes));
            dispatch_events(shared, events, deferred);
        }
        Ok(())
    }

    fn drain_local_to_remote(
        shared: &Shared,
        remote: &mut Session,
        deferred: &mut VecDeque<Message>,
    ) -> Result<Vec<Message>, TransportError> {
        flush_deferred(shared, deferred);
        let mut out = Vec::new();
        loop {
            let tx = shared.session.lock().poll_transmit(shared.clock.now())?;
            let Some(Transmit::Chunk { bytes, .. }) = tx else {
                break;
            };
            remote.on_message(LinkMessage::Binary(bytes), shared.clock.now())?;
            while let Some(event) = remote.poll_event() {
                if let Event::Message(msg) = event {
                    out.push(msg);
                }
            }
        }
        Ok(out)
    }

    #[test]
    fn oversized_answer_fails_pending_request_and_cancels() -> Result<(), TransportError> {
        let (shared, mut remote) = blocking_test_pair(64)?;
        let mut deferred = VecDeque::new();
        let (tx, rx) = mpsc::sync_channel(1);
        let id = shared.register(tx);

        remote.push(Message {
            kind: ChunkKind::Response,
            priority: Priority::Normal,
            id,
            payload: vec![0xAA; 200],
        })?;
        deliver_remote_to_local(&shared, &mut remote, &mut deferred)?;

        assert_eq!(
            rx.try_recv().expect("oversized response error"),
            Err(TransportError::MessageTooLarge { max: 64 })
        );
        let sent = drain_local_to_remote(&shared, &mut remote, &mut deferred)?;
        assert_eq!(sent.len(), 1);
        assert_eq!((sent[0].kind, sent[0].id), (ChunkKind::Cancel, id));
        Ok(())
    }

    #[test]
    fn oversized_peer_request_is_refused_and_oversized_event_is_dropped()
    -> Result<(), TransportError> {
        let (shared, mut remote) = blocking_test_pair(64)?;
        let mut deferred = VecDeque::new();

        // Peer-owned even request id -> refused with ErrorCode::MessageTooLarge.
        remote.push(Message {
            kind: ChunkKind::Request,
            priority: Priority::Normal,
            id: 2,
            payload: vec![0xBB; 200],
        })?;
        // Oversized event -> dropped without sending any reply.
        remote.push(Message {
            kind: ChunkKind::Event,
            priority: Priority::Normal,
            id: 0,
            payload: vec![0xCC; 200],
        })?;
        deliver_remote_to_local(&shared, &mut remote, &mut deferred)?;

        let sent = drain_local_to_remote(&shared, &mut remote, &mut deferred)?;
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].kind, ChunkKind::Error);
        assert_eq!(sent[0].id, 2);
        assert_eq!(sent[0].payload, vec![ErrorCode::MessageTooLarge as u8]);
        assert!(shared.session.lock().is_open());
        Ok(())
    }

    #[test]
    fn peer_body_end_and_cancel_reach_incoming_subscriber() -> Result<(), TransportError> {
        let (shared, mut remote) = blocking_test_pair(1024)?;
        let mut deferred = VecDeque::new();
        let (tx, rx) = mpsc::sync_channel(8);
        *shared.incoming_tx.lock() = Some(tx);

        for msg in [
            Message {
                kind: ChunkKind::StreamItem,
                priority: Priority::Normal,
                id: 2,
                payload: b"part".to_vec(),
            },
            Message {
                kind: ChunkKind::StreamEnd,
                priority: Priority::Normal,
                id: 2,
                payload: b"err".to_vec(),
            },
            Message {
                kind: ChunkKind::Cancel,
                priority: Priority::Normal,
                id: 2,
                payload: Vec::new(),
            },
            Message {
                kind: ChunkKind::StreamItem,
                priority: Priority::Normal,
                id: 1,
                payload: b"ignored-stream-item".to_vec(),
            },
        ] {
            remote.push(msg)?;
        }
        deliver_remote_to_local(&shared, &mut remote, &mut deferred)?;

        assert_eq!(
            rx.try_recv().expect("body item").0,
            Incoming::Body {
                id: 2,
                payload: b"part".to_vec(),
            }
        );
        assert_eq!(
            rx.try_recv().expect("body end").0,
            Incoming::BodyEnd {
                id: 2,
                error: Some(b"err".to_vec()),
            }
        );
        assert_eq!(rx.try_recv().expect("cancel").0, Incoming::Cancel { id: 2 });
        assert!(rx.try_recv().is_err());
        Ok(())
    }
}
