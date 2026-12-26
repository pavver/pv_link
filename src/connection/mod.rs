//! Established connections shared by client and server.

mod core;
mod dispatch;
mod peer;
pub(crate) mod setup;
mod stream;

pub(crate) use self::core::{Core, Inbound};
pub(crate) use dispatch::refuse;
pub use peer::Incoming;
pub(crate) use peer::Peer;
pub(crate) use pv_link_core::crypto::{RxCipher, TxCipher};
pub use pv_link_core::session::CloseInfo;
pub use stream::ResponseStream;

/// A value handed to a caller that stopped waiting (its receiver is gone) has nowhere to go;
/// that is no error of the transport, so it is only traced.
pub(crate) fn unclaimed<E>(handed: Result<(), E>, what: &'static str) {
    if handed.is_err() {
        tracing::trace!(what, "receiver gone, value dropped");
    }
}

use crate::error::TransportError;
use crate::frame::{Limits, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE};
use crate::runtime::Duration;
use pv_link_core::session::SessionConfig;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

/// Process-unique identifier of one physical connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConnectionId(pub u64);

impl ConnectionId {
    pub(crate) fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn#{}", self.0)
    }
}

/// Limits and timers of an established connection (derived from client / server config).
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectionLimits {
    pub chunk_size: usize,
    pub max_message_size: usize,
    pub max_partial_messages: usize,
    pub queue_capacity: usize,
    pub incoming_capacity: usize,
    pub flow_window: usize,
    pub heartbeat_interval: Duration,
    pub heartbeat_timeout: Duration,
}

impl ConnectionLimits {
    /// Chunks must fit one Noise message and messages must be allowed at all.
    pub(crate) fn validate(&self) -> Result<(), TransportError> {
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
