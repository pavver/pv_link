use crate::connection::ConnectionLimits;
use crate::connection::setup::validate_protocol_string;
use crate::crypto::Keypair;
use crate::error::TransportError;
use crate::frame::{
    DEFAULT_CHUNK_SIZE, DEFAULT_FLOW_WINDOW, DEFAULT_MAX_MESSAGE_SIZE,
    DEFAULT_MAX_PARTIAL_MESSAGES, MAX_CHUNK_SIZE,
};
use std::time::Duration;

/// Server side transport configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Protocol name expected from clients.
    pub protocol_name: String,
    /// Exact protocol version; other versions receive `PROTOCOL_REJECTED`.
    pub protocol_version: String,
    /// Static Noise key of the server (its fingerprint is shown to users for TOFU).
    pub server_key: Keypair,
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
    /// Capacity of the incoming message channel; a slow handler applies backpressure to the socket.
    pub incoming_capacity: usize,
    /// Ping after this long without incoming frames.
    pub heartbeat_interval: Duration,
    /// Connection is dead if nothing arrives this long after a ping.
    pub heartbeat_timeout: Duration,
    /// Version exchange + Noise + authentication must finish within this time.
    pub handshake_timeout: Duration,
    /// Skip Noise (tests only).
    #[cfg(feature = "insecure-plain")]
    pub insecure_plain: bool,
}

impl ServerConfig {
    pub fn new(
        protocol_name: impl Into<String>,
        protocol_version: impl Into<String>,
        server_key: Keypair,
    ) -> Result<Self, TransportError> {
        let config = Self {
            protocol_name: protocol_name.into(),
            protocol_version: protocol_version.into(),
            server_key,
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            max_partial_messages: DEFAULT_MAX_PARTIAL_MESSAGES,
            queue_capacity: 1024,
            flow_window: DEFAULT_FLOW_WINDOW,
            incoming_capacity: 64,
            heartbeat_interval: Duration::from_secs(15),
            heartbeat_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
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
            incoming_capacity: self.incoming_capacity,
            flow_window: self.flow_window,
            heartbeat_interval: self.heartbeat_interval,
            heartbeat_timeout: self.heartbeat_timeout,
        }
    }
}
