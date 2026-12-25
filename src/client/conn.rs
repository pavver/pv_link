//! Client side view of one established connection: request table and dispatcher.

use super::events::EventHub;
use super::profile::Endpoint;
use super::unclaimed;
use crate::connection::{CloseInfo, ConnectionId, Core, Inbound};
use crate::error::TransportError;
use crate::frame::{ChunkKind, CloseReason, ErrorCode, Message, Priority};
use crate::runtime::{Duration, Instant, sleep_until, spawn_detached};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::pin::pin;
use std::sync::Arc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc, oneshot, watch};

/// Final outcome of a streamed response, delivered after its last item.
pub(crate) type StreamEnd = oneshot::Receiver<Result<(), TransportError>>;

enum Pending {
    Single(oneshot::Sender<Result<Vec<u8>, TransportError>>),
    Stream {
        items: mpsc::Sender<Vec<u8>>,
        /// Separate from `items` so the outcome is never lost when the item buffer is full.
        end: oneshot::Sender<Result<(), TransportError>>,
    },
}

struct Table {
    next_id: u32,
    pending: HashMap<u32, Pending>,
}

pub(crate) struct ClientConn {
    core: Arc<Core>,
    pub(crate) endpoint: Endpoint,
    table: Mutex<Table>,
    idle: Notify,
}

impl ClientConn {
    pub(crate) fn start(
        core: Arc<Core>,
        inbound: mpsc::Receiver<Inbound>,
        endpoint: Endpoint,
        events: Arc<EventHub>,
    ) -> Arc<Self> {
        let conn = Arc::new(Self {
            core,
            endpoint,
            table: Mutex::new(Table {
                next_id: 1,
                pending: HashMap::new(),
            }),
            idle: Notify::new(),
        });
        spawn_detached(dispatch(Arc::clone(&conn), inbound, events));
        conn
    }

    pub(crate) fn id(&self) -> ConnectionId {
        self.core.id()
    }

    pub(crate) fn is_open(&self) -> bool {
        self.core.is_open()
    }

    pub(crate) fn close(&self, reason: CloseReason) {
        Arc::clone(&self.core).close(reason);
    }

    pub(crate) async fn closed(&self) {
        self.core.closed().await;
    }

    pub(crate) fn close_info(&self) -> Option<CloseInfo> {
        self.core.close_info()
    }

    pub(crate) fn rtt(&self) -> watch::Receiver<Option<Duration>> {
        self.core.rtt()
    }

    fn register(&self, entry: Pending) -> u32 {
        let mut table = self.table.lock();
        loop {
            let id = table.next_id;
            table.next_id = if id == u32::MAX { 1 } else { id + 1 };
            if let std::collections::hash_map::Entry::Vacant(slot) = table.pending.entry(id) {
                slot.insert(entry);
                return id;
            }
        }
    }

    fn take(&self, id: u32) -> Option<Pending> {
        let mut table = self.table.lock();
        let entry = table.pending.remove(&id);
        if table.pending.is_empty() {
            self.idle.notify_waiters();
        }
        entry
    }

    fn stream_sender(&self, id: u32) -> Option<mpsc::Sender<Vec<u8>>> {
        match self.table.lock().pending.get(&id) {
            Some(Pending::Stream { items, .. }) => Some(items.clone()),
            _ => None,
        }
    }

    /// Tell the server to stop working on a request nobody waits for any more.
    fn send_cancel(&self, id: u32) {
        if let Err(e) = self.core.send_control(ChunkKind::Cancel, id, &[]) {
            tracing::debug!(connection = %self.id(), error = %e, "failed to send cancel");
        }
    }

    fn has_pending(&self) -> bool {
        !self.table.lock().pending.is_empty()
    }

    /// Send a request and wait for its response. Dropping the future sends `Cancel`.
    pub(crate) async fn request(
        self: &Arc<Self>,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<Vec<u8>, TransportError> {
        let (tx, rx) = oneshot::channel();
        let id = self.register(Pending::Single(tx));
        let mut guard = CancelGuard::new(Arc::clone(self), id);
        self.core
            .send(ChunkKind::Request, priority, id, payload)
            .await?;
        guard.sent = true;
        let result = rx.await.unwrap_or(Err(TransportError::ConnectionLost));
        guard.disarm();
        result
    }

    /// Send a streaming request; items arrive on the returned receiver.
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        payload: Vec<u8>,
        priority: Priority,
        capacity: usize,
    ) -> Result<(mpsc::Receiver<Vec<u8>>, StreamEnd, CancelGuard), TransportError> {
        let (items, rx) = mpsc::channel(capacity.max(1));
        let (end, end_rx) = oneshot::channel();
        let id = self.register(Pending::Stream { items, end });
        let mut guard = CancelGuard::new(Arc::clone(self), id);
        self.core
            .send(ChunkKind::Request, priority, id, payload)
            .await?;
        guard.sent = true;
        Ok((rx, end_rx, guard))
    }

    pub(crate) async fn send_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.core
            .send(ChunkKind::ClientEvent, priority, 0, payload)
            .await
    }

    /// Let in-flight requests finish (up to `timeout`), then close the connection.
    pub(crate) async fn drain(self: Arc<Self>, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            let mut idle = pin!(self.idle.notified());
            idle.as_mut().enable();
            if !self.has_pending() || !self.core.is_open() {
                break;
            }
            tokio::select! {
                _ = idle => {}
                _ = sleep_until(deadline) => {
                    tracing::debug!(connection = %self.id(), "drain timeout");
                    break;
                }
                _ = self.core.closed() => break,
            }
        }
        self.close(CloseReason::Normal);
    }

    fn fail_all(&self, error: TransportError) {
        let drained: Vec<Pending> = {
            let mut table = self.table.lock();
            table.pending.drain().map(|(_, p)| p).collect()
        };
        for entry in drained {
            deliver(entry, Err(error.clone()));
        }
        self.idle.notify_waiters();
    }
}

/// Removes a pending request on drop and tells the server to cancel it.
pub(crate) struct CancelGuard {
    conn: Arc<ClientConn>,
    id: u32,
    armed: bool,
    /// The request reached the send queue, so the server may know it.
    sent: bool,
}

impl CancelGuard {
    fn new(conn: Arc<ClientConn>, id: u32) -> Self {
        Self {
            conn,
            id,
            armed: true,
            sent: false,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if self.armed && self.conn.take(self.id).is_some() && self.sent && self.conn.is_open() {
            self.conn.send_cancel(self.id);
        }
    }
}

fn deliver(entry: Pending, result: Result<Vec<u8>, TransportError>) {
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

async fn dispatch(
    conn: Arc<ClientConn>,
    mut inbound: mpsc::Receiver<Inbound>,
    events: Arc<EventHub>,
) {
    let max = conn.core.limits().max_message_size;
    while let Some(msg) = inbound.recv().await {
        match msg {
            Inbound::Message(Message {
                kind, id, payload, ..
            }) => on_message(&conn, &events, kind, id, payload, max).await,
            Inbound::TooLarge { kind, id } => {
                tracing::debug!(connection = %conn.id(), ?kind, id, "dropping oversized message");
                if kind != ChunkKind::Event
                    && let Some(entry) = conn.take(id)
                {
                    conn.send_cancel(id);
                    deliver(entry, Err(TransportError::MessageTooLarge { max }));
                }
            }
        }
    }
    conn.fail_all(TransportError::ConnectionLost);
}

/// One complete message from the server, handed to whoever waits for it.
async fn on_message(
    conn: &ClientConn,
    events: &EventHub,
    kind: ChunkKind,
    id: u32,
    payload: Vec<u8>,
    max: usize,
) {
    match kind {
        ChunkKind::Event => events.publish(payload).await,
        ChunkKind::StreamItem => {
            if let Some(tx) = conn.stream_sender(id) {
                // Backpressure: a slow stream consumer slows down reading.
                unclaimed(tx.send(payload).await, "stream item");
            }
        }
        ChunkKind::Response | ChunkKind::StreamEnd | ChunkKind::Error => {
            if let Some(entry) = conn.take(id) {
                answer(entry, kind, payload, max);
            }
        }
        other => {
            tracing::debug!(connection = %conn.id(), ?other, "ignoring unexpected message from server");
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

/// The error an `Error` chunk from the server stands for.
fn refusal(payload: &[u8], max: usize) -> TransportError {
    match payload.first().copied().and_then(ErrorCode::from_u8) {
        Some(ErrorCode::MessageTooLarge) => TransportError::MessageTooLarge { max },
        _ => TransportError::Protocol("server refused the request".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
