use crate::connection::{CloseInfo, ConnectionId, Core, Inbound};
use crate::crypto::PublicKey;
use crate::error::TransportError;
use crate::frame::{ChunkKind, CloseReason, ErrorCode, Message, Priority};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Message received from a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A request; answer with `respond` or `stream_item` + `stream_end`.
    Request {
        id: u32,
        priority: Priority,
        payload: Vec<u8>,
    },
    /// A fire-and-forget client event.
    ClientEvent {
        priority: Priority,
        payload: Vec<u8>,
    },
    /// The client cancelled request / stream `id`.
    Cancel { id: u32 },
}

/// Cheap, cloneable handle for sending to one client connection.
#[derive(Clone)]
pub struct ConnectionHandle {
    pub(crate) core: Arc<Core>,
    pub(crate) peer_key: PublicKey,
    /// Priority of requests that have not been answered yet (responses inherit it).
    pub(crate) inflight: Arc<Mutex<HashMap<u32, Priority>>>,
}

impl ConnectionHandle {
    pub fn id(&self) -> ConnectionId {
        self.core.id()
    }

    /// Static key of the client device.
    pub fn peer_key(&self) -> &PublicKey {
        &self.peer_key
    }

    /// Send the single response to request `id`, waiting for queue space.
    pub async fn respond(&self, id: u32, payload: Vec<u8>) -> Result<(), TransportError> {
        let priority = self.inflight.lock().remove(&id).unwrap_or(Priority::Normal);
        let res = self
            .core
            .send(ChunkKind::Response, priority, id, payload)
            .await;
        if let Err(TransportError::MessageTooLarge { .. }) = res {
            // Tell the client instead of letting the request time out.
            self.send_error(id, ErrorCode::MessageTooLarge).await;
        }
        res
    }

    /// Send one element of a streamed response to request `id`.
    pub async fn stream_item(&self, id: u32, payload: Vec<u8>) -> Result<(), TransportError> {
        let priority = self.request_priority(id);
        let res = self
            .core
            .send(ChunkKind::StreamItem, priority, id, payload)
            .await;
        if let Err(TransportError::MessageTooLarge { .. }) = res {
            self.inflight.lock().remove(&id);
            self.send_error(id, ErrorCode::MessageTooLarge).await;
        }
        res
    }

    /// Finish the stream of request `id`; `error` is an opaque non-empty error payload.
    pub async fn stream_end(&self, id: u32, error: Option<Vec<u8>>) -> Result<(), TransportError> {
        let priority = self.inflight.lock().remove(&id).unwrap_or(Priority::Normal);
        let payload = match error {
            Some(e) if e.is_empty() => vec![0],
            Some(e) => e,
            None => Vec::new(),
        };
        self.core
            .send(ChunkKind::StreamEnd, priority, id, payload)
            .await
    }

    /// Push an uncorrelated event, waiting for queue space.
    pub async fn push_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.core.send(ChunkKind::Event, priority, 0, payload).await
    }

    /// Push an event without waiting; `BufferFull` when the queue of that priority is full.
    pub fn try_push_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        self.core.try_send(ChunkKind::Event, priority, 0, payload)
    }

    /// Flush queued data and close with `reason` (e.g. `Replaced`).
    pub fn close(&self, reason: CloseReason) {
        self.core.close(reason);
    }

    pub fn is_open(&self) -> bool {
        self.core.is_open()
    }

    /// Completes when the connection is closed.
    pub async fn closed(&self) {
        self.core.closed().await;
    }

    /// Reason of the close, once closed.
    pub fn close_info(&self) -> Option<CloseInfo> {
        self.core.close_info()
    }

    fn request_priority(&self, id: u32) -> Priority {
        self.inflight
            .lock()
            .get(&id)
            .copied()
            .unwrap_or(Priority::Normal)
    }

    async fn send_error(&self, id: u32, code: ErrorCode) {
        if let Err(e) = self
            .core
            .send(ChunkKind::Error, Priority::Normal, id, vec![code as u8])
            .await
        {
            tracing::debug!(connection = %self.core.id(), error = %e, "failed to send error frame");
        }
    }
}

/// Incoming messages of one connection. Dropping it closes the connection.
pub struct IncomingReceiver {
    pub(crate) rx: mpsc::Receiver<Inbound>,
    pub(crate) handle: ConnectionHandle,
}

impl IncomingReceiver {
    /// Next client message; `None` once the connection is closed.
    pub async fn recv(&mut self) -> Option<Incoming> {
        loop {
            match self.rx.recv().await? {
                Inbound::Message(Message {
                    kind,
                    priority,
                    id,
                    payload,
                }) => match kind {
                    ChunkKind::Request if id != 0 => {
                        self.handle.inflight.lock().insert(id, priority);
                        return Some(Incoming::Request {
                            id,
                            priority,
                            payload,
                        });
                    }
                    ChunkKind::ClientEvent => {
                        return Some(Incoming::ClientEvent { priority, payload });
                    }
                    ChunkKind::Cancel => return Some(Incoming::Cancel { id }),
                    other => {
                        tracing::debug!(connection = %self.handle.id(), ?other, id, "ignoring unexpected message from client");
                    }
                },
                Inbound::TooLarge {
                    kind: ChunkKind::Request,
                    id,
                } => {
                    tracing::debug!(connection = %self.handle.id(), id, "request too large");
                    self.handle.send_error(id, ErrorCode::MessageTooLarge).await;
                }
                Inbound::TooLarge { kind, .. } => {
                    tracing::debug!(connection = %self.handle.id(), ?kind, "dropping oversized message");
                }
            }
        }
    }
}

impl Drop for IncomingReceiver {
    fn drop(&mut self) {
        self.handle.core.close(CloseReason::Normal);
    }
}
