use crate::connection::{CloseInfo, ConnectionId, Incoming, Peer, ResponseStream};
use crate::crypto::PublicKey;
use crate::error::TransportError;
use crate::frame::{CloseReason, ErrorCode, Priority};
use crate::runtime::MaybeSend;
use futures_util::Stream;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Cheap, cloneable handle for sending to and answering one client connection.
#[derive(Clone)]
pub struct ConnectionHandle {
    pub(crate) peer: Arc<Peer>,
    pub(crate) peer_key: PublicKey,
}

impl ConnectionHandle {
    pub fn id(&self) -> ConnectionId {
        self.peer.id()
    }

    /// Static key of the client device.
    pub fn peer_key(&self) -> &PublicKey {
        &self.peer_key
    }

    // ---------------------------------------------------------------------
    // Outgoing requests, streams and events
    // ---------------------------------------------------------------------

    /// Send a request to the client and wait for its response. Dropping the future sends `Cancel`.
    pub async fn request(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<Vec<u8>, TransportError> {
        self.peer.request(payload, priority).await
    }

    /// Start a streamed request to the client; the request is sent on the first `next()`.
    /// Dropping the stream sends `Cancel`.
    pub fn request_stream(&self, payload: Vec<u8>, priority: Priority) -> ResponseStream {
        let peer = Arc::clone(&self.peer);
        let capacity = peer.limits().incoming_capacity;
        ResponseStream::new(Box::pin(async move {
            peer.open_stream(payload, priority, capacity).await
        }))
    }

    /// Send a request with a streamed upload body and wait for its single response.
    ///
    /// Stops pulling from `body` if the client answers early.
    pub async fn request_with_body<S>(
        &self,
        payload: Vec<u8>,
        priority: Priority,
        body: S,
    ) -> Result<Vec<u8>, TransportError>
    where
        S: Stream<Item = Vec<u8>> + Unpin + MaybeSend,
    {
        self.peer.request_with_body(payload, priority, body).await
    }

    /// Send an uncorrelated event, waiting for queue space.
    pub async fn send_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.peer.send_event(payload, priority).await
    }

    /// Push an uncorrelated event, waiting for queue space (alias for [`Self::send_event`]).
    pub async fn push_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.send_event(payload, priority).await
    }

    /// Push an event without waiting; `BufferFull` when the queue of that priority is full.
    pub fn try_push_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.peer.try_send_event(payload, priority)
    }

    // ---------------------------------------------------------------------
    // Answering incoming requests
    // ---------------------------------------------------------------------

    /// Send the single response to request `id`, waiting for queue space.
    pub async fn respond(&self, id: u32, payload: Vec<u8>) -> Result<(), TransportError> {
        self.peer.respond(id, payload).await
    }

    /// Send one element of a streamed response to request `id`.
    pub async fn stream_item(&self, id: u32, payload: Vec<u8>) -> Result<(), TransportError> {
        self.peer.stream_item(id, payload).await
    }

    /// Finish the stream of request `id`; `error` is an opaque non-empty error payload.
    pub async fn stream_end(&self, id: u32, error: Option<Vec<u8>>) -> Result<(), TransportError> {
        self.peer.stream_end(id, error).await
    }

    /// Report a transport-level error for request `id`.
    pub async fn send_error(&self, id: u32, code: ErrorCode) -> Result<(), TransportError> {
        self.peer.send_error(id, code).await
    }

    // ---------------------------------------------------------------------
    // Lifecycle
    // ---------------------------------------------------------------------

    /// Flush queued data and close with `reason` (e.g. `Replaced`).
    pub fn close(&self, reason: CloseReason) {
        self.peer.close(reason);
    }

    pub fn is_open(&self) -> bool {
        self.peer.is_open()
    }

    /// Completes when the connection is closed.
    pub async fn closed(&self) {
        self.peer.closed().await;
    }

    /// Reason of the close, once closed.
    pub fn close_info(&self) -> Option<CloseInfo> {
        self.peer.close_info()
    }
}

/// Incoming messages of one connection. Dropping it closes the connection.
pub struct IncomingReceiver {
    pub(crate) rx: mpsc::Receiver<Incoming>,
    pub(crate) peer: Arc<Peer>,
}

impl IncomingReceiver {
    /// Next client message; `None` once the connection is closed.
    pub async fn recv(&mut self) -> Option<Incoming> {
        self.rx.recv().await
    }
}

impl Drop for IncomingReceiver {
    fn drop(&mut self) {
        self.peer.close(CloseReason::Normal);
    }
}
