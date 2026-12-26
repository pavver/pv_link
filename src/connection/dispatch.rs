//! Symmetric inbound message dispatcher for a [`Peer`].

use super::peer::{Incoming, Peer, Pending};
use super::{Inbound, unclaimed};
use crate::error::TransportError;
use crate::frame::{ChunkKind, ErrorCode, Message, Priority};
use crate::runtime::spawn_detached;
use pv_link_core::ids::{Role, owner};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

/// Route every inbound message by kind and id parity into the outgoing request table or `incoming`.
pub(super) async fn dispatch(
    peer: Arc<Peer>,
    mut inbound: mpsc::Receiver<Inbound>,
    incoming: mpsc::Sender<Incoming>,
) {
    let max = peer.limits().max_message_size;
    let my_role = peer.role();
    let peer_role = my_role.peer();
    while let Some(msg) = inbound.recv().await {
        match msg {
            Inbound::Message(message) => {
                on_message(&peer, &incoming, my_role, peer_role, message, max).await;
            }
            Inbound::TooLarge { kind, id } => {
                on_too_large(&peer, my_role, peer_role, kind, id, max).await;
            }
        }
    }
    peer.fail_all(TransportError::ConnectionLost);
}

async fn on_message(
    peer: &Arc<Peer>,
    incoming: &mpsc::Sender<Incoming>,
    my_role: Role,
    peer_role: Role,
    msg: Message,
    max: usize,
) {
    let Message {
        kind,
        priority,
        id,
        payload,
    } = msg;
    let id_owner = owner(id);
    match kind {
        ChunkKind::Event | ChunkKind::ClientEvent => {
            forward(peer, incoming, Incoming::Event { priority, payload }).await;
        }
        _ if id_owner == Some(peer_role) => {
            on_peer_request(peer, incoming, kind, priority, id, payload).await;
        }
        _ if id_owner == Some(my_role) => on_answer(peer, kind, id, payload, max).await,
        _ => ignore(peer, kind, id),
    }
}

/// A message about a request the peer started: the request, its upload body or its cancel.
async fn on_peer_request(
    peer: &Arc<Peer>,
    incoming: &mpsc::Sender<Incoming>,
    kind: ChunkKind,
    priority: Priority,
    id: u32,
    payload: Vec<u8>,
) {
    match kind {
        ChunkKind::Request => {
            peer.record_inflight(id, priority);
            let request = Incoming::Request {
                id,
                priority,
                payload,
            };
            // Never wait here: answers to our own requests come through this same loop.
            if incoming.try_send(request).is_err() {
                refuse(peer, id, ErrorCode::Unavailable);
            }
        }
        ChunkKind::StreamItem => forward(peer, incoming, Incoming::Body { id, payload }).await,
        ChunkKind::StreamEnd => {
            let error = (!payload.is_empty()).then_some(payload);
            forward(peer, incoming, Incoming::BodyEnd { id, error }).await;
        }
        ChunkKind::Cancel => {
            peer.remove_inflight(id);
            forward(peer, incoming, Incoming::Cancel { id }).await;
        }
        other => ignore(peer, other, id),
    }
}

/// A message about a request this side started: a streamed item or the last word on it.
async fn on_answer(peer: &Peer, kind: ChunkKind, id: u32, payload: Vec<u8>, max: usize) {
    match kind {
        ChunkKind::StreamItem => {
            if let Some(tx) = peer.stream_sender(id) {
                // Backpressure: a slow stream consumer slows down reading; items already
                // received before close must still be delivered.
                unclaimed(tx.send(payload).await, "stream item");
            }
        }
        ChunkKind::Response | ChunkKind::StreamEnd | ChunkKind::Error => {
            if let Some(entry) = peer.take_pending(id) {
                answer(entry, kind, payload, max);
            }
        }
        other => ignore(peer, other, id),
    }
}

fn ignore(peer: &Peer, kind: ChunkKind, id: u32) {
    tracing::debug!(connection = %peer.id(), ?kind, id, "ignoring unexpected message from peer");
}

async fn on_too_large(
    peer: &Arc<Peer>,
    my_role: Role,
    peer_role: Role,
    kind: ChunkKind,
    id: u32,
    max: usize,
) {
    let id_owner = owner(id);
    if id_owner == Some(my_role) {
        tracing::debug!(connection = %peer.id(), ?kind, id, "dropping oversized answer");
        if let Some(entry) = peer.take_pending(id) {
            peer.send_cancel(id);
            deliver(entry, Err(TransportError::MessageTooLarge { max }));
        }
    } else if id_owner == Some(peer_role)
        && matches!(kind, ChunkKind::Request | ChunkKind::StreamItem)
    {
        tracing::debug!(connection = %peer.id(), ?kind, id, "peer message too large");
        refuse(peer, id, ErrorCode::MessageTooLarge);
    } else {
        tracing::debug!(connection = %peer.id(), ?kind, id, "dropping oversized message");
    }
}

/// Refuse the peer's request `id` with `code`. The error frame is sent from its own task: waiting
/// here for room in the send queue would stop the reading of everything behind it.
pub(crate) fn refuse(peer: &Arc<Peer>, id: u32, code: ErrorCode) {
    tracing::debug!(connection = %peer.id(), id, ?code, "request refused");
    peer.remove_inflight(id);
    let peer = Arc::clone(peer);
    spawn_detached(async move { peer.send_error_best_effort(id, code).await });
}

/// Hand `item` to the application, waiting for room; gives up once the connection is closed.
async fn forward(peer: &Peer, incoming: &mpsc::Sender<Incoming>, item: Incoming) {
    tokio::select! {
        sent = incoming.send(item) => unclaimed(sent, "incoming"),
        _ = peer.closed() => {}
    }
}

pub(super) fn deliver(entry: Pending, result: Result<Vec<u8>, TransportError>) {
    match entry {
        Pending::Single(tx) => unclaimed(tx.send(result), "response"),
        Pending::Stream { items, end } => {
            // A plain response to a stream request: one item, then the end.
            let outcome = result.and_then(|payload| match items.try_send(payload) {
                Ok(()) | Err(TrySendError::Closed(_)) => Ok(()),
                Err(TrySendError::Full(_)) => Err(TransportError::Protocol(
                    "a response after stream items found the stream buffer full".into(),
                )),
            });
            unclaimed(end.send(outcome), "stream end");
        }
    }
}

/// The last word on a request: its response, the end of its stream, or a refusal.
fn answer(entry: Pending, kind: ChunkKind, payload: Vec<u8>, max: usize) {
    match (kind, entry) {
        (ChunkKind::StreamEnd, Pending::Stream { end, .. }) => {
            let outcome = if payload.is_empty() {
                Ok(())
            } else {
                Err(TransportError::Remote(payload))
            };
            unclaimed(end.send(outcome), "stream end");
        }
        (ChunkKind::StreamEnd, single) => deliver(
            single,
            Err(TransportError::Protocol(
                "stream end for a single request".into(),
            )),
        ),
        (ChunkKind::Error, entry) => deliver(entry, Err(refusal(&payload, max))),
        (_, entry) => deliver(entry, Ok(payload)),
    }
}

/// The error an `Error` chunk from the peer stands for.
fn refusal(payload: &[u8], max: usize) -> TransportError {
    match payload.first().copied().and_then(ErrorCode::from_u8) {
        Some(ErrorCode::MessageTooLarge) => TransportError::MessageTooLarge { max },
        _ => TransportError::Protocol("peer refused the request".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::core::tests::{delivered, test_pair};
    use pv_link_core::session::Event;
    use tokio::sync::oneshot;

    /// What the peer receives from `core` once the dispatcher has had its turn.
    async fn sent_to_peer(
        core: &crate::connection::Core,
        remote: &mut pv_link_core::session::Session,
    ) -> Vec<Message> {
        for _ in 0..100 {
            let events = delivered(core, remote);
            if !events.is_empty() {
                return events
                    .into_iter()
                    .filter_map(|e| match e {
                        Event::Message(m) => Some(m),
                        _ => None,
                    })
                    .collect();
            }
            tokio::task::yield_now().await;
        }
        Vec::new()
    }

    #[tokio::test]
    async fn an_oversized_request_from_the_peer_is_refused_as_too_large()
    -> Result<(), TransportError> {
        let (core, mut remote) = test_pair(64, 8)?;
        let (inbound, rx) = mpsc::channel(4);
        let (_peer, _incoming) = Peer::start(Arc::clone(&core), rx, Role::Acceptor);
        let too_large = Inbound::TooLarge {
            kind: ChunkKind::Request,
            id: 1,
        };
        inbound.send(too_large).await.expect("dispatcher runs");
        let sent = sent_to_peer(&core, &mut remote).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(sent[0].kind, ChunkKind::Error);
        assert_eq!(sent[0].id, 1);
        assert_eq!(sent[0].payload, vec![ErrorCode::MessageTooLarge as u8]);
        Ok(())
    }

    type RequestTask = tokio::task::JoinHandle<Result<Vec<u8>, TransportError>>;

    /// A dispatcher over `core` fed from the returned sender, with one request of ours in flight.
    fn start_with_a_request(
        core: &Arc<crate::connection::Core>,
    ) -> (mpsc::Sender<Inbound>, RequestTask, mpsc::Receiver<Incoming>) {
        let (inbound, rx) = mpsc::channel(4);
        let (peer, incoming) = Peer::start(Arc::clone(core), rx, Role::Acceptor);
        let request =
            tokio::spawn(async move { peer.request(b"q".to_vec(), Priority::Normal).await });
        (inbound, request, incoming)
    }

    #[tokio::test]
    async fn an_oversized_answer_fails_the_request_and_cancels_it() -> Result<(), TransportError> {
        let (core, mut remote) = test_pair(64, 8)?;
        let (inbound, request, _incoming) = start_with_a_request(&core);
        let sent = sent_to_peer(&core, &mut remote).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        let id = sent[0].id;
        assert_eq!(id, 2, "the acceptor's first request id");

        let too_large = Inbound::TooLarge {
            kind: ChunkKind::Response,
            id,
        };
        inbound.send(too_large).await.expect("dispatcher runs");
        let result = request.await.expect("request task");
        assert_eq!(
            result,
            Err(TransportError::MessageTooLarge { max: 1 << 20 })
        );
        let sent = sent_to_peer(&core, &mut remote).await;
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!((sent[0].kind, sent[0].id), (ChunkKind::Cancel, id));
        Ok(())
    }

    #[tokio::test]
    async fn a_close_ends_the_dispatcher_even_when_nobody_reads() -> Result<(), TransportError> {
        let (core, _remote) = test_pair(64, 8)?;
        let (inbound, request, _unread) = start_with_a_request(&core);
        tokio::task::yield_now().await;
        let filler = tokio::spawn(async move {
            for _ in 0..32 {
                let event = Message {
                    kind: ChunkKind::Event,
                    priority: Priority::Normal,
                    id: 0,
                    payload: Vec::new(),
                };
                if inbound.send(Inbound::Message(event)).await.is_err() {
                    break;
                }
            }
        });
        tokio::task::yield_now().await;
        core.abort(crate::frame::CloseReason::Normal);
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), request)
            .await
            .expect("the request ends once the connection is closed")
            .expect("request task");
        assert_eq!(result, Err(TransportError::ConnectionLost));
        filler.abort();
        Ok(())
    }

    #[tokio::test]
    async fn an_oversized_event_is_only_dropped() -> Result<(), TransportError> {
        let (core, mut remote) = test_pair(64, 8)?;
        let (inbound, rx) = mpsc::channel(4);
        let (peer, mut incoming) = Peer::start(Arc::clone(&core), rx, Role::Acceptor);
        let too_large = Inbound::TooLarge {
            kind: ChunkKind::Event,
            id: 0,
        };
        inbound.send(too_large).await.expect("dispatcher runs");
        drop(inbound);
        assert!(incoming.recv().await.is_none());
        assert!(delivered(&core, &mut remote).is_empty());
        assert!(peer.is_open());
        Ok(())
    }

    #[test]
    fn a_response_that_finds_the_stream_buffer_full_ends_the_stream_with_an_error() {
        let (items, mut items_rx) = mpsc::channel(1);
        let (end, mut end_rx) = oneshot::channel();
        assert!(items.try_send(b"item".to_vec()).is_ok());

        deliver(Pending::Stream { items, end }, Ok(b"response".to_vec()));

        assert_eq!(items_rx.try_recv().ok(), Some(b"item".to_vec()));
        assert!(matches!(
            end_rx.try_recv(),
            Ok(Err(TransportError::Protocol(_)))
        ));
    }

    #[test]
    fn a_plain_response_to_a_stream_request_is_one_item_then_the_end() {
        let (items, mut items_rx) = mpsc::channel(1);
        let (end, mut end_rx) = oneshot::channel();

        deliver(Pending::Stream { items, end }, Ok(b"response".to_vec()));

        assert_eq!(items_rx.try_recv().ok(), Some(b"response".to_vec()));
        assert!(matches!(end_rx.try_recv(), Ok(Ok(()))));
    }

    fn stream() -> (
        Pending,
        mpsc::Receiver<Vec<u8>>,
        oneshot::Receiver<Result<(), TransportError>>,
    ) {
        let (items, items_rx) = mpsc::channel(4);
        let (end, end_rx) = oneshot::channel();
        (Pending::Stream { items, end }, items_rx, end_rx)
    }

    #[test]
    fn a_stream_end_closes_the_stream_with_ok_or_the_remote_error() {
        let (entry, _items, mut end) = stream();
        answer(entry, ChunkKind::StreamEnd, Vec::new(), 16);
        assert!(matches!(end.try_recv(), Ok(Ok(()))));

        let (entry, _items, mut end) = stream();
        answer(entry, ChunkKind::StreamEnd, b"boom".to_vec(), 16);
        assert!(matches!(end.try_recv(), Ok(Err(TransportError::Remote(p))) if p == b"boom"));
    }

    #[test]
    fn a_stream_end_for_a_single_request_is_a_protocol_error() {
        let (tx, mut rx) = oneshot::channel();
        answer(Pending::Single(tx), ChunkKind::StreamEnd, Vec::new(), 16);
        assert!(matches!(
            rx.try_recv(),
            Ok(Err(TransportError::Protocol(_)))
        ));
    }

    #[test]
    fn a_response_is_handed_over_and_an_error_chunk_becomes_the_refusal() {
        let (tx, mut rx) = oneshot::channel();
        answer(Pending::Single(tx), ChunkKind::Response, b"ok".to_vec(), 16);
        assert_eq!(rx.try_recv().ok(), Some(Ok(b"ok".to_vec())));

        let (tx, mut rx) = oneshot::channel();
        answer(
            Pending::Single(tx),
            ChunkKind::Error,
            vec![ErrorCode::MessageTooLarge as u8],
            16,
        );
        assert_eq!(
            rx.try_recv().ok(),
            Some(Err(TransportError::MessageTooLarge { max: 16 }))
        );
    }

    #[test]
    fn refusals_name_too_large_messages_and_nothing_else() {
        let too_large = [ErrorCode::MessageTooLarge as u8];
        assert_eq!(
            refusal(&too_large, 8),
            TransportError::MessageTooLarge { max: 8 }
        );
        for payload in [&[][..], &[ErrorCode::Unavailable as u8], &[0], &[99]] {
            assert!(matches!(refusal(payload, 8), TransportError::Protocol(_)));
        }
    }
}
