use thiserror::Error;

/// Top-level error type for all transport operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The endpoint URL cannot be parsed or uses an unsupported scheme.
    #[error("invalid endpoint URL: {0}")]
    InvalidUrl(String),

    /// The configuration is invalid (protocol name, limits, keys).
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// The link could not be opened (DNS, TCP, TLS, WebSocket upgrade, timeout).
    #[error("connection failed: {0}")]
    ConnectionFailed(String),

    /// An established connection was closed or died.
    #[error("connection lost")]
    ConnectionLost,

    /// Version exchange or Noise handshake failed.
    #[error("handshake failed: {0}")]
    HandshakeFailed(String),

    /// The server speaks a different protocol version.
    #[error("version mismatch: client={client}, server={server}")]
    VersionMismatch { client: String, server: String },

    /// The server presented a key different from the pinned one (fingerprints).
    #[error("server key mismatch: expected={expected}, actual={actual}")]
    ServerKeyMismatch { expected: String, actual: String },

    /// Authentication was rejected or credentials are missing.
    #[error("unauthorized")]
    Unauthorized,

    /// No response within the request timeout.
    #[error("request timed out")]
    RequestTimeout,

    /// The request was cancelled by the peer or locally.
    #[error("request cancelled")]
    Cancelled,

    /// A logical message exceeds `max_message_size`.
    #[error("message exceeds maximum size of {max} bytes")]
    MessageTooLarge { max: usize },

    /// A non-blocking send found the queue full.
    #[error("send queue is full")]
    BufferFull,

    /// No endpoint is reachable and the offline grace period has elapsed.
    #[error("offline")]
    Offline,

    /// The client or connection was shut down locally.
    #[error("transport shut down")]
    Shutdown,

    /// Device key storage failed.
    #[error("key store error: {0}")]
    KeyStore(String),

    /// The peer violated the wire format.
    #[error("protocol violation: {0}")]
    Protocol(String),

    /// A response stream was terminated by the server with an error payload.
    #[error("stream ended with remote error ({} bytes)", .0.len())]
    Remote(Vec<u8>),
}

impl From<pv_link_core::Error> for TransportError {
    fn from(error: pv_link_core::Error) -> Self {
        match error {
            pv_link_core::Error::Protocol(text) => Self::Protocol(text),
            pv_link_core::Error::Handshake(text) => Self::HandshakeFailed(text),
            pv_link_core::Error::Key(text) => Self::KeyStore(text),
            pv_link_core::Error::Closed => Self::ConnectionLost,
            pv_link_core::Error::TooLarge { max } => Self::MessageTooLarge { max },
        }
    }
}

impl From<pv_link_core::setup::SetupError> for TransportError {
    fn from(error: pv_link_core::setup::SetupError) -> Self {
        use pv_link_core::setup::SetupError;
        match error {
            SetupError::VersionMismatch { client, server } => {
                Self::VersionMismatch { client, server }
            }
            SetupError::ServerKeyMismatch { expected, actual } => Self::ServerKeyMismatch {
                expected: expected.fingerprint(),
                actual: actual.fingerprint(),
            },
            SetupError::Rejected { .. } | SetupError::NoCredentials => Self::Unauthorized,
            SetupError::Failed(error) => error.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_errors_keep_their_meaning_and_text() {
        let cases = [
            (
                pv_link_core::Error::Protocol("p".into()),
                TransportError::Protocol("p".into()),
            ),
            (
                pv_link_core::Error::Handshake("h".into()),
                TransportError::HandshakeFailed("h".into()),
            ),
            (
                pv_link_core::Error::Key("k".into()),
                TransportError::KeyStore("k".into()),
            ),
            (pv_link_core::Error::Closed, TransportError::ConnectionLost),
            (
                pv_link_core::Error::TooLarge { max: 9 },
                TransportError::MessageTooLarge { max: 9 },
            ),
        ];
        for (core, transport) in cases {
            assert_eq!(TransportError::from(core), transport);
        }
    }

    #[test]
    fn setup_errors_tell_callers_what_stopped_the_setup() {
        use pv_link_core::setup::SetupError;
        let expected = pv_link_core::Keypair::generate().expect("test key").public;
        let actual = pv_link_core::Keypair::generate().expect("test key").public;
        let cases = [
            (
                SetupError::VersionMismatch {
                    client: "1".into(),
                    server: "2".into(),
                },
                TransportError::VersionMismatch {
                    client: "1".into(),
                    server: "2".into(),
                },
            ),
            (
                SetupError::ServerKeyMismatch { expected, actual },
                TransportError::ServerKeyMismatch {
                    expected: expected.fingerprint(),
                    actual: actual.fingerprint(),
                },
            ),
            (
                SetupError::Rejected {
                    reason: b"no".to_vec(),
                },
                TransportError::Unauthorized,
            ),
            (SetupError::NoCredentials, TransportError::Unauthorized),
            (
                SetupError::Failed(pv_link_core::Error::Closed),
                TransportError::ConnectionLost,
            ),
        ];
        for (setup, transport) in cases {
            assert_eq!(TransportError::from(setup), transport);
        }
    }
}
