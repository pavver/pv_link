//! Established connections shared by client and server.

mod cipher;
mod core;
pub(crate) mod setup;

pub use self::core::CloseInfo;
pub(crate) use self::core::{Core, Inbound};
pub(crate) use cipher::{RxCipher, TxCipher};

use crate::runtime::Duration;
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
