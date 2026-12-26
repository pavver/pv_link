//! Established connections shared by client and server.

mod core;
pub(crate) mod setup;

pub(crate) use self::core::{Core, Inbound};
pub(crate) use pv_link_core::crypto::{RxCipher, TxCipher};
pub use pv_link_core::session::CloseInfo;

use crate::error::TransportError;
use crate::frame::MAX_CHUNK_SIZE;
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
        if self.chunk_size == 0 || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(TransportError::InvalidConfig(format!(
                "chunk_size must be in 1..={MAX_CHUNK_SIZE}"
            )));
        }
        if self.max_message_size == 0 || self.max_partial_messages == 0 {
            return Err(TransportError::InvalidConfig(
                "message limits must be positive".into(),
            ));
        }
        Ok(())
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
