use super::backoff::{BackoffStrategy, ExponentialBackoff};
use crate::connection::ConnectionLimits;
use crate::connection::setup::validate_protocol_string;
use crate::error::TransportError;
use crate::frame::{
    DEFAULT_CHUNK_SIZE, DEFAULT_FLOW_WINDOW, DEFAULT_MAX_MESSAGE_SIZE,
    DEFAULT_MAX_PARTIAL_MESSAGES, MAX_CHUNK_SIZE,
};
use crate::runtime::Duration;
use std::sync::Arc;

/// Client side transport configuration.
#[derive(Clone)]
pub struct ClientConfig {
    pub protocol_name: String,
    pub protocol_version: String,
    /// Payload bytes per chunk.
    pub chunk_size: usize,
    /// Maximum size of one logical message.
    pub max_message_size: usize,
    /// Maximum number of simultaneously incomplete incoming messages.
    pub max_partial_messages: usize,
    /// Outgoing queue capacity per priority level, in chunks.
    pub queue_capacity: usize,
    /// Unacknowledged `Stream` / `Bulk` payload bytes allowed in flight; 0 disables flow control.
    ///
    /// Bounds how long low priority data in socket buffers can delay `Normal` traffic
    /// (about `flow_window / bandwidth`) and caps low priority throughput at `flow_window / RTT`.
    pub flow_window: usize,
    /// Capacity of the incoming event channel of each `EventReceiver`.
    pub event_capacity: usize,
    /// Ping after this long without incoming frames.
    pub heartbeat_interval: Duration,
    /// Connection is dead if nothing arrives this long after a ping.
    pub heartbeat_timeout: Duration,
    /// WebSocket open timeout for `Local` endpoints (fast probing inside a cycle).
    pub connect_timeout_local: Duration,
    /// WebSocket open timeout for `Remote` / `Dev` endpoints.
    pub connect_timeout_remote: Duration,
    /// Version exchange + Noise + authentication timeout after the socket is open.
    pub handshake_timeout: Duration,
    /// Upper bound for `request` / `send_event`, including waiting for a connection.
    pub request_timeout: Duration,
    /// After this long in `Offline`, requests fail immediately with `Offline`.
    pub offline_grace: Duration,
    /// How long an old connection may finish its requests after a seamless switch.
    pub drain_timeout: Duration,
    /// While online on a lower ranked endpoint (e.g. `Remote` at home after a missed
    /// `Local` probe), retry the better ones this often; zero disables it.
    pub upgrade_interval: Duration,
    /// Pause between full endpoint cycles.
    pub backoff: Arc<dyn BackoffStrategy>,
    /// Skip Noise (tests only).
    #[cfg(feature = "insecure-plain")]
    pub insecure_plain: bool,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("protocol_name", &self.protocol_name)
            .field("protocol_version", &self.protocol_version)
            .field("chunk_size", &self.chunk_size)
            .field("max_message_size", &self.max_message_size)
            .field("request_timeout", &self.request_timeout)
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    pub fn new(
        protocol_name: impl Into<String>,
        protocol_version: impl Into<String>,
    ) -> Result<Self, TransportError> {
        let config = Self {
            protocol_name: protocol_name.into(),
            protocol_version: protocol_version.into(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_partial_messages: DEFAULT_MAX_PARTIAL_MESSAGES,
            queue_capacity: 1024,
            flow_window: DEFAULT_FLOW_WINDOW,
            event_capacity: 256,
            heartbeat_interval: Duration::from_secs(15),
            heartbeat_timeout: Duration::from_secs(10),
            connect_timeout_local: Duration::from_secs(2),
            connect_timeout_remote: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            offline_grace: Duration::from_secs(5),
            drain_timeout: Duration::from_secs(5),
            upgrade_interval: Duration::from_secs(120),
            backoff: Arc::new(ExponentialBackoff::new(
                Duration::from_secs(1),
                2.0,
                Duration::from_secs(30),
            )),
            #[cfg(feature = "insecure-plain")]
            insecure_plain: false,
        };
        config.validate()?;
        Ok(config)
    }

    /// Check names and limits; call again after changing fields.
    pub fn validate(&self) -> Result<(), TransportError> {
        validate_protocol_string("protocol name", &self.protocol_name)?;
        validate_protocol_string("protocol version", &self.protocol_version)?;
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

    pub(crate) fn limits(&self) -> ConnectionLimits {
        ConnectionLimits {
            chunk_size: self.chunk_size,
            max_message_size: self.max_message_size,
            max_partial_messages: self.max_partial_messages,
            queue_capacity: self.queue_capacity,
            incoming_capacity: self.event_capacity,
            flow_window: self.flow_window,
            heartbeat_interval: self.heartbeat_interval,
            heartbeat_timeout: self.heartbeat_timeout,
        }
    }
}
