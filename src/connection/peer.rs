//! Symmetric connection peer shared by client and server.

use super::dispatch::{deliver, dispatch};
use super::routing::Incoming;
use super::stream::OpenedStream;
use super::table::RequestTable;
use super::{CloseInfo, ConnectionId, ConnectionLimits, Core, Inbound};
use crate::error::TransportError;
use crate::frame::{ChunkKind, CloseReason, ErrorCode, Priority};
use crate::runtime::{Duration, Instant, MaybeSend, sleep_until, spawn_detached};
use futures_util::{Stream, StreamExt};
use parking_lot::Mutex;
use pv_link_core::ids::Role;
use std::collections::HashMap;
use std::pin::pin;
use std::sync::Arc;
use tokio::sync::{Notify, mpsc, oneshot, watch};

pub(super) enum Pending {
    Single(oneshot::Sender<Result<Vec<u8>, TransportError>>),
    Stream {
        items: mpsc::Sender<Vec<u8>>,
        /// Separate from `items` so the outcome is never lost when the item buffer is full.
        end: oneshot::Sender<Result<(), TransportError>>,
    },
}

/// Shared request/response/stream layer over one [`Core`], parameterized by [`Role`].
pub(crate) struct Peer {
    core: Arc<Core>,
    role: Role,
    table: Mutex<RequestTable<Pending>>,
    /// Priorities of incoming peer requests still unanswered (responses inherit them).
    inflight: Mutex<HashMap<u32, Priority>>,
    idle: Notify,
}

impl Peer {
    /// Start the symmetric dispatcher over an established connection core.
    pub(crate) fn start(
        core: Arc<Core>,
        inbound: mpsc::Receiver<Inbound>,
        role: Role,
    ) -> (Arc<Self>, mpsc::Receiver<Incoming>) {
        let capacity = core.limits().incoming_capacity.max(1);
        let (incoming_tx, incoming_rx) = mpsc::channel(capacity);
        let peer = Arc::new(Self {
            core,
            role,
            table: Mutex::new(RequestTable::new(role)),
            inflight: Mutex::new(HashMap::new()),
            idle: Notify::new(),
        });
        spawn_detached(dispatch(Arc::clone(&peer), inbound, incoming_tx));
        (peer, incoming_rx)
    }

    pub(crate) fn id(&self) -> ConnectionId {
        self.core.id()
    }

    pub(crate) fn role(&self) -> Role {
        self.role
    }

    pub(crate) fn limits(&self) -> &ConnectionLimits {
        self.core.limits()
    }

    pub(crate) fn is_open(&self) -> bool {
        self.core.is_open()
    }

    pub(crate) fn close(&self, reason: CloseReason) {
        self.core.close(reason);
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

    // ---------------------------------------------------------------------
    // Outgoing requests, streams and events
    // ---------------------------------------------------------------------

    /// Send a request and wait for its response. Dropping the future sends `Cancel`.
    pub(crate) async fn request(
        self: &Arc<Self>,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<Vec<u8>, TransportError> {
        let (tx, rx) = oneshot::channel();
        let mut guard = self
            .send_request(Pending::Single(tx), payload, priority)
            .await?;
        let result = rx.await.unwrap_or(Err(TransportError::ConnectionLost));
        guard.disarm();
        result
    }

    /// Register `pending`, send the request and return the guard that cancels it if dropped.
    async fn send_request(
        self: &Arc<Self>,
        pending: Pending,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<CancelGuard, TransportError> {
        let id = self.register(pending);
        let mut guard = CancelGuard::new(Arc::clone(self), id);
        self.core
            .send(ChunkKind::Request, priority, id, payload)
            .await?;
        guard.sent = true;
        Ok(guard)
    }

    /// Send a request followed by streamed body items and `StreamEnd`, returning the single response.
    ///
    /// Stops pulling from `body` as soon as the peer answers (response or error).
    pub(crate) async fn request_with_body<S>(
        self: &Arc<Self>,
        payload: Vec<u8>,
        priority: Priority,
        mut body: S,
    ) -> Result<Vec<u8>, TransportError>
    where
        S: Stream<Item = Vec<u8>> + Unpin + MaybeSend,
    {
        let (tx, mut rx) = oneshot::channel();
        let mut guard = self
            .send_request(Pending::Single(tx), payload, priority)
            .await?;
        let id = guard.id;
        let sent = async {
            while let Some(item) = body.next().await {
                self.core
                    .send(ChunkKind::StreamItem, priority, id, item)
                    .await?;
            }
            self.core
                .send(ChunkKind::StreamEnd, priority, id, Vec::new())
                .await
        };
        // An early answer ends the upload: the rest of the body is not pulled.
        let early = tokio::select! {
            biased;
            answer = &mut rx => Some(answer),
            sent = sent => {
                sent?;
                None
            }
        };
        let answer = match early {
            Some(answer) => answer,
            None => rx.await,
        };
        guard.disarm();
        answer.unwrap_or(Err(TransportError::ConnectionLost))
    }

    /// Send a streaming request; items arrive on the returned channel.
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        payload: Vec<u8>,
        priority: Priority,
        capacity: usize,
    ) -> Result<OpenedStream, TransportError> {
        let (items, rx) = mpsc::channel(capacity.max(1));
        let (end, end_rx) = oneshot::channel();
        let guard = self
            .send_request(Pending::Stream { items, end }, payload, priority)
            .await?;
        Ok(OpenedStream {
            rx,
            end: end_rx,
            guard,
        })
    }

    /// Send an uncorrelated event, waiting for queue space.
    pub(crate) async fn send_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.core.send(ChunkKind::Event, priority, 0, payload).await
    }

    /// Send an uncorrelated event without waiting; `BufferFull` when that priority queue is full.
    #[cfg(feature = "server")]
    pub(crate) fn try_send_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.core.try_send(ChunkKind::Event, priority, 0, payload)
    }

    // ---------------------------------------------------------------------
    // Answering incoming requests
    // ---------------------------------------------------------------------

    /// Send the single response to request `id`, waiting for queue space.
    pub(crate) async fn respond(&self, id: u32, payload: Vec<u8>) -> Result<(), TransportError> {
        let priority = self.take_priority(id);
        let res = self
            .core
            .send(ChunkKind::Response, priority, id, payload)
            .await;
        if let Err(TransportError::MessageTooLarge { .. }) = res {
            self.send_error_best_effort(id, ErrorCode::MessageTooLarge)
                .await;
        }
        res
    }

    /// Send one element of a streamed response to request `id`.
    pub(crate) async fn stream_item(
        &self,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        let priority = self.request_priority(id);
        let res = self
            .core
            .send(ChunkKind::StreamItem, priority, id, payload)
            .await;
        if let Err(TransportError::MessageTooLarge { .. }) = res {
            self.remove_inflight(id);
            self.send_error_best_effort(id, ErrorCode::MessageTooLarge)
                .await;
        }
        res
    }

    /// Finish the stream of request `id`; `error` is an opaque non-empty error payload.
    pub(crate) async fn stream_end(
        &self,
        id: u32,
        error: Option<Vec<u8>>,
    ) -> Result<(), TransportError> {
        let priority = self.take_priority(id);
        let payload = super::routing::stream_end_payload(error);
        self.core
            .send(ChunkKind::StreamEnd, priority, id, payload)
            .await
    }

    /// Report a transport-level error for request `id`.
    pub(crate) async fn send_error(&self, id: u32, code: ErrorCode) -> Result<(), TransportError> {
        let priority = self.take_priority(id);
        self.core
            .send(ChunkKind::Error, priority, id, vec![code as u8])
            .await
    }

    /// Let in-flight outgoing requests finish (up to `timeout`), then close the connection.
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

    // ---------------------------------------------------------------------
    // Table and inflight helpers (used by dispatcher and CancelGuard)
    // ---------------------------------------------------------------------

    fn register(&self, entry: Pending) -> u32 {
        self.table.lock().register(entry)
    }

    pub(super) fn take_pending(&self, id: u32) -> Option<Pending> {
        let mut table = self.table.lock();
        let entry = table.take(id);
        if table.is_empty() {
            self.idle.notify_waiters();
        }
        entry
    }

    pub(super) fn stream_sender(&self, id: u32) -> Option<mpsc::Sender<Vec<u8>>> {
        match self.table.lock().get(id) {
            Some(Pending::Stream { items, .. }) => Some(items.clone()),
            _ => None,
        }
    }

    pub(super) fn send_cancel(&self, id: u32) {
        if let Err(e) = self.core.send_control(ChunkKind::Cancel, id, &[]) {
            tracing::debug!(connection = %self.id(), error = %e, "failed to send cancel");
        }
    }

    pub(super) fn record_inflight(&self, id: u32, priority: Priority) {
        self.inflight.lock().insert(id, priority);
    }

    pub(super) fn remove_inflight(&self, id: u32) {
        self.inflight.lock().remove(&id);
    }

    pub(super) fn fail_all(&self, error: TransportError) {
        let drained = self.table.lock().drain();
        for entry in drained {
            deliver(entry, Err(error.clone()));
        }
        self.idle.notify_waiters();
    }

    fn has_pending(&self) -> bool {
        !self.table.lock().is_empty()
    }

    fn request_priority(&self, id: u32) -> Priority {
        self.inflight
            .lock()
            .get(&id)
            .copied()
            .unwrap_or(Priority::Normal)
    }

    fn take_priority(&self, id: u32) -> Priority {
        self.inflight.lock().remove(&id).unwrap_or(Priority::Normal)
    }

    pub(super) async fn send_error_best_effort(&self, id: u32, code: ErrorCode) {
        if let Err(e) = self.send_error(id, code).await {
            tracing::debug!(connection = %self.id(), error = %e, "failed to send error frame");
        }
    }
}

/// Removes a pending request on drop and tells the peer to cancel it.
pub(crate) struct CancelGuard {
    peer: Arc<Peer>,
    id: u32,
    armed: bool,
    /// The request reached the send queue, so the peer may know it.
    sent: bool,
}

impl CancelGuard {
    fn new(peer: Arc<Peer>, id: u32) -> Self {
        Self {
            peer,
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
        if self.armed
            && self.peer.take_pending(self.id).is_some()
            && self.sent
            && self.peer.is_open()
        {
            self.peer.send_cancel(self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::core::tests::test_pair;
    use crate::runtime::timeout;

    fn started() -> Result<(Arc<Peer>, Arc<Core>, pv_link_core::session::Session), TransportError> {
        let (core, remote) = test_pair(64, 8)?;
        let (_inbound, rx) = mpsc::channel(4);
        let (peer, _incoming) = Peer::start(Arc::clone(&core), rx, Role::Dialer);
        Ok((peer, core, remote))
    }

    #[tokio::test]
    async fn a_closed_peer_is_no_longer_open() -> Result<(), TransportError> {
        let (peer, _core, _remote) = started()?;
        assert!(peer.is_open());
        peer.close(CloseReason::Normal);
        assert!(!peer.is_open());
        Ok(())
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn an_event_sent_without_waiting_reaches_the_peer() -> Result<(), TransportError> {
        use crate::connection::core::tests::delivered;
        use pv_link_core::session::Event;

        let (peer, core, mut remote) = started()?;
        peer.try_send_event(b"hello".to_vec(), Priority::Normal)?;
        let payloads: Vec<_> = delivered(&core, &mut remote)
            .into_iter()
            .filter_map(|event| match event {
                Event::Message(m) if m.kind == ChunkKind::Event => Some(m.payload),
                _ => None,
            })
            .collect();
        assert_eq!(payloads, vec![b"hello".to_vec()]);
        Ok(())
    }

    #[tokio::test]
    async fn draining_an_idle_peer_closes_it_at_once() -> Result<(), TransportError> {
        let (peer, _core, _remote) = started()?;
        timeout(
            Duration::from_secs(5),
            Arc::clone(&peer).drain(Duration::from_secs(60)),
        )
        .await
        .expect("nothing is in flight, so the drain does not wait");
        assert!(!peer.is_open());
        Ok(())
    }

    #[tokio::test]
    async fn draining_closes_the_peer_when_requests_outlive_the_timeout()
    -> Result<(), TransportError> {
        let (peer, _core, _remote) = started()?;
        let asker = Arc::clone(&peer);
        let unanswered =
            tokio::spawn(async move { asker.request(b"q".to_vec(), Priority::Normal).await });
        while !peer.has_pending() {
            tokio::task::yield_now().await;
        }
        Arc::clone(&peer).drain(Duration::from_millis(50)).await;
        assert!(!peer.is_open());
        unanswered.abort();
        Ok(())
    }
}
