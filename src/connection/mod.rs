//! Established connections shared by client and server.

#[cfg(feature = "ws")]
mod core;
#[cfg(feature = "ws")]
mod dispatch;
#[cfg(feature = "ws")]
mod peer;
pub(crate) mod routing;
pub(crate) mod setup;
#[cfg(feature = "ws")]
mod stream;
pub(crate) mod table;

#[cfg(all(test, feature = "ws"))]
pub(crate) use self::core::tests::test_pair;
#[cfg(feature = "ws")]
pub(crate) use self::core::{Core, Inbound};
#[cfg(feature = "ws")]
pub(crate) use dispatch::refuse;
#[cfg(feature = "ws")]
pub(crate) use peer::Peer;
#[cfg(any(feature = "ws", test))]
pub(crate) use pv_link_core::crypto::{RxCipher, TxCipher};
pub use pv_link_core::session::CloseInfo;
pub use routing::Incoming;
#[cfg(feature = "ws")]
pub use stream::ResponseStream;

/// A value handed to a caller that stopped waiting (its receiver is gone) has nowhere to go;
/// that is no error of the transport, so it is only traced.
pub(crate) fn unclaimed<E>(handed: Result<(), E>, what: &'static str) {
    if handed.is_err() {
        tracing::trace!(what, "receiver gone, value dropped");
    }
}

/// Push a logical message into `session` without blocking, mapping a full queue to `BufferFull`.
#[cfg(any(
    feature = "server",
    all(feature = "blocking", not(target_arch = "wasm32"))
))]
pub(crate) fn push_nonblocking(
    session: &mut pv_link_core::session::Session,
    kind: crate::frame::ChunkKind,
    priority: crate::frame::Priority,
    id: u32,
    payload: Vec<u8>,
) -> Result<(), TransportError> {
    match offer_message(session, kind, priority, id, payload)? {
        None => Ok(()),
        Some(_) => Err(TransportError::BufferFull),
    }
}

/// Queue a data message, or hand its payload back (`Ok(Some)`) when its level has no room.
#[cfg(any(
    feature = "server",
    all(feature = "blocking", not(target_arch = "wasm32"))
))]
pub(crate) fn offer_message(
    session: &mut pv_link_core::session::Session,
    kind: crate::frame::ChunkKind,
    priority: crate::frame::Priority,
    id: u32,
    payload: Vec<u8>,
) -> Result<Option<Vec<u8>>, TransportError> {
    let msg = crate::frame::Message {
        kind,
        priority,
        id,
        payload,
    };
    match session.push(msg)? {
        pv_link_core::mux::Push::Queued => Ok(None),
        pv_link_core::mux::Push::Full(msg) => Ok(Some(msg.payload)),
    }
}

use crate::error::TransportError;
use crate::frame::{
    DEFAULT_CHUNK_SIZE, DEFAULT_FLOW_WINDOW, DEFAULT_MAX_MESSAGE_SIZE,
    DEFAULT_MAX_PARTIAL_MESSAGES, Limits, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE,
};
use pv_link_core::session::SessionConfig;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

/// Process-unique identifier of one physical connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConnectionId(pub u64);

impl ConnectionId {
    pub(crate) fn next() -> Self {
        // A lock, not AtomicU64: 32-bit targets such as the ESP32's Xtensa have no 64-bit atomics.
        static NEXT: parking_lot::Mutex<u64> = parking_lot::Mutex::new(1);
        let mut next = NEXT.lock();
        let id = *next;
        *next += 1;
        Self(id)
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn#{}", self.0)
    }
}

/// Framing, queue, flow-control and heartbeat limits of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// Payload bytes per chunk.
    pub chunk_size: usize,
    /// Maximum size of one logical message.
    pub max_message_size: usize,
    /// Maximum number of simultaneously incomplete incoming messages.
    pub max_partial_messages: usize,
    /// Outgoing queue capacity per priority level, in chunks.
    pub queue_capacity: usize,
    /// Capacity of the incoming channel for peer requests and events.
    pub incoming_capacity: usize,
    /// Unacknowledged `Stream` / `Bulk` payload bytes allowed in flight; 0 disables flow control.
    pub flow_window: usize,
    /// Ping after this long without incoming frames.
    pub heartbeat_interval: Duration,
    /// Connection is dead if nothing arrives this long after a ping.
    pub heartbeat_timeout: Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_partial_messages: DEFAULT_MAX_PARTIAL_MESSAGES,
            queue_capacity: 64,
            incoming_capacity: 64,
            flow_window: DEFAULT_FLOW_WINDOW,
            heartbeat_interval: Duration::from_secs(15),
            heartbeat_timeout: Duration::from_secs(10),
        }
    }
}

impl ConnectionLimits {
    /// Chunks must fit one Noise message and messages must be allowed at all.
    pub fn validate(&self) -> Result<(), TransportError> {
        let min_chunk = MIN_CHUNK_SIZE as usize;
        if self.chunk_size < min_chunk || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(TransportError::InvalidConfig(format!(
                "chunk_size must be in {min_chunk}..={MAX_CHUNK_SIZE}"
            )));
        }
        if self.max_message_size == 0 || self.max_partial_messages == 0 {
            return Err(TransportError::InvalidConfig(
                "message limits must be positive".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn to_limits(self) -> Limits {
        Limits {
            max_chunk: u32::try_from(self.chunk_size).unwrap_or(u32::MAX),
            max_message: u32::try_from(self.max_message_size).unwrap_or(u32::MAX),
            max_partial: u32::try_from(self.max_partial_messages).unwrap_or(u32::MAX),
        }
    }

    pub(crate) fn to_session_config(self) -> SessionConfig {
        SessionConfig {
            chunk_size: self.chunk_size,
            queue_capacity: self.queue_capacity,
            max_message_size: self.max_message_size,
            flow_window: self.flow_window,
            max_partial_messages: self.max_partial_messages,
            heartbeat_interval: self.heartbeat_interval,
            heartbeat_timeout: self.heartbeat_timeout,
        }
    }
}

#[cfg(test)]
pub(crate) fn test_cipher_pair() -> ((TxCipher, RxCipher), (TxCipher, RxCipher)) {
    use crate::crypto::{Keypair, NoiseHandshake};
    let client_key = Keypair::generate().expect("test client key");
    let server_key = Keypair::generate().expect("test server key");
    let mut init = NoiseHandshake::initiator(&client_key).expect("test noise init");
    let mut resp = NoiseHandshake::responder(&server_key).expect("test noise resp");
    let m1 = init.write().expect("test noise m1");
    resp.read(&m1).expect("test noise read m1");
    let m2 = resp.write().expect("test noise m2");
    init.read(&m2).expect("test noise read m2");
    let m3 = init.write().expect("test noise m3");
    resp.read(&m3).expect("test noise read m3");
    let (tx, rx) = init.into_transport().expect("test noise init transport");
    let (peer_tx, peer_rx) = resp.into_transport().expect("test noise resp transport");
    (
        (TxCipher::Noise(tx), RxCipher::Noise(rx)),
        (TxCipher::Noise(peer_tx), RxCipher::Noise(peer_rx)),
    )
}

#[cfg(test)]
mod tests {
    use super::ConnectionId;

    #[test]
    fn each_connection_gets_its_own_id() {
        assert_ne!(ConnectionId::next(), ConnectionId::next());
    }
}
