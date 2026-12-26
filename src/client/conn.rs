//! Client side view of one established connection: peer wrapper, responder and incoming routing.

use super::events::EventHub;
use super::profile::Endpoint;
use crate::connection::{
    CloseInfo, ConnectionId, Core, Inbound, Incoming, Peer, refuse, unclaimed,
};
use crate::error::TransportError;
use crate::frame::{CloseReason, ErrorCode, Priority};
use crate::runtime::{Duration, MaybeSend, spawn_detached};
use futures_util::Stream;
use parking_lot::Mutex;
use pv_link_core::ids::Role;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

pub(crate) type RequestSlot = Arc<Mutex<Option<mpsc::Sender<(Incoming, Responder)>>>>;

/// Cheap, cloneable handle for answering incoming server requests on the connection they arrived on.
///
/// If that connection is gone, answering fails with [`TransportError::ConnectionLost`].
#[derive(Clone)]
pub struct Responder {
    peer: Arc<Peer>,
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder")
            .field("connection_id", &self.peer.id())
            .finish()
    }
}

impl Responder {
    pub(crate) fn new(peer: Arc<Peer>) -> Self {
        Self { peer }
    }

    /// Connection this request arrived on.
    pub fn connection_id(&self) -> ConnectionId {
        self.peer.id()
    }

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
}

/// Incoming server requests (and their upload bodies / cancellations) in arrival order.
pub struct IncomingRequestReceiver {
    rx: mpsc::Receiver<(Incoming, Responder)>,
}

impl IncomingRequestReceiver {
    pub(crate) fn new(rx: mpsc::Receiver<(Incoming, Responder)>) -> Self {
        Self { rx }
    }

    /// Next incoming message and its responder; `None` once the client shuts down.
    pub async fn recv(&mut self) -> Option<(Incoming, Responder)> {
        self.rx.recv().await
    }
}

pub(crate) struct ClientConn {
    pub(crate) peer: Arc<Peer>,
    pub(crate) endpoint: Endpoint,
}

impl ClientConn {
    pub(crate) fn start(
        core: Arc<Core>,
        inbound: mpsc::Receiver<Inbound>,
        endpoint: Endpoint,
        events: Arc<EventHub>,
        requests: RequestSlot,
    ) -> Arc<Self> {
        let (peer, peer_incoming) = Peer::start(core, inbound, Role::Dialer);
        spawn_detached(forward_incoming(
            Arc::clone(&peer),
            peer_incoming,
            events,
            requests,
        ));
        Arc::new(Self { peer, endpoint })
    }

    pub(crate) fn id(&self) -> ConnectionId {
        self.peer.id()
    }

    pub(crate) fn is_open(&self) -> bool {
        self.peer.is_open()
    }

    pub(crate) fn close(&self, reason: CloseReason) {
        self.peer.close(reason);
    }

    pub(crate) async fn closed(&self) {
        self.peer.closed().await;
    }

    pub(crate) fn close_info(&self) -> Option<CloseInfo> {
        self.peer.close_info()
    }

    pub(crate) fn rtt(&self) -> watch::Receiver<Option<Duration>> {
        self.peer.rtt()
    }

    pub(crate) async fn request(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<Vec<u8>, TransportError> {
        self.peer.request(payload, priority).await
    }

    pub(crate) async fn request_with_body<S>(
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

    pub(crate) async fn send_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.peer.send_event(payload, priority).await
    }

    pub(crate) async fn drain(self: Arc<Self>, timeout: Duration) {
        Arc::clone(&self.peer).drain(timeout).await;
    }
}

async fn forward_incoming(
    peer: Arc<Peer>,
    mut incoming: mpsc::Receiver<Incoming>,
    events: Arc<EventHub>,
    requests: RequestSlot,
) {
    let responder = Responder::new(Arc::clone(&peer));
    while let Some(item) = incoming.recv().await {
        match item {
            Incoming::Event { payload, .. } => {
                tokio::select! {
                    biased;
                    () = events.publish(payload) => {}
                    () = peer.closed() => return,
                }
            }
            Incoming::Request { id, .. } => {
                let tx = requests.lock().clone();
                let taken = tx.is_some_and(|tx| tx.try_send((item, responder.clone())).is_ok());
                if !taken {
                    refuse(&peer, id, ErrorCode::Unavailable);
                }
            }
            other => {
                let tx = requests.lock().clone();
                if let Some(tx) = tx {
                    tokio::select! {
                        biased;
                        sent = tx.send((other, responder.clone())) => {
                            unclaimed(sent, "incoming request");
                        }
                        () = peer.closed() => return,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::test_pair;

    #[tokio::test]
    async fn an_event_that_arrived_before_the_close_still_reaches_subscribers()
    -> Result<(), TransportError> {
        // The race is a coin toss per run, so one run proves little: try many fresh pairs.
        for _ in 0..32 {
            let (core, _remote) = test_pair(64, 8)?;
            let (_inbound, inbound_rx) = mpsc::channel(1);
            let (peer, _) = Peer::start(Arc::clone(&core), inbound_rx, Role::Dialer);
            let events = Arc::new(EventHub::new(4));
            let mut subscriber = events.subscribe();
            let (incoming, incoming_rx) = mpsc::channel(4);
            let event = Incoming::Event {
                priority: Priority::Normal,
                payload: b"last words".to_vec(),
            };
            incoming.send(event).await.expect("the receiver is held");
            drop(incoming);
            core.abort(CloseReason::Normal);
            forward_incoming(peer, incoming_rx, events, RequestSlot::default()).await;
            assert_eq!(subscriber.recv().await, Some(b"last words".to_vec()));
        }
        Ok(())
    }
}
