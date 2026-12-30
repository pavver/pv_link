use super::profile::{EndpointId, EndpointKindTag};
use crate::connection::ConnectionId;
use crate::crypto::PublicKey;
use crate::error::TransportError;
use crate::frame::CloseReason;
use crate::runtime::Duration;

/// Client transport state, published through `TransportClient::state()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportState {
    /// No profile set.
    Idle,
    /// Trying `endpoint` (no active connection).
    Connecting { endpoint: EndpointId },
    /// Active connection.
    Online {
        endpoint: EndpointId,
        kind: EndpointKindTag,
        rtt: Option<Duration>,
    },
    /// Online on `from`, establishing a better connection to `to` in the background.
    Switching { from: EndpointId, to: EndpointId },
    /// All endpoints failed; next cycle in `retry_in`.
    Reconnecting { attempt: u32, retry_in: Duration },
    /// The application reported no network; waiting for a network hint.
    Offline,
    /// Credentials rejected or missing; waiting for `provide_credentials()`.
    Unauthorized,
    /// Terminal until the profile changes or `reconnect_now()`.
    VersionMismatch { client: String, server: String },
    /// Terminal until the profile changes; fingerprints of both keys.
    ServerKeyMismatch { expected: String, actual: String },
}

impl TransportState {
    pub fn is_online(&self) -> bool {
        matches!(self, Self::Online { .. } | Self::Switching { .. })
    }

    /// States that never leave without an application action.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Unauthorized | Self::VersionMismatch { .. } | Self::ServerKeyMismatch { .. }
        )
    }
}

/// Connection lifecycle events, published through `TransportClient::connection_events()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionEvent {
    /// A new connection became active; the protocol layer should send its session `Hello`.
    Established {
        connection_id: ConnectionId,
        endpoint: EndpointId,
        /// Previous active connection (reconnect or seamless switch).
        resumed_from: Option<ConnectionId>,
        /// `AuthDecision::Accepted.payload` of this connection.
        auth_payload: Vec<u8>,
    },
    /// An active connection was lost.
    Lost {
        connection_id: ConnectionId,
        reason: Option<CloseReason>,
    },
    /// One attempt to reach `endpoint` failed and the client will try again; `error` says why
    /// (refused, unreachable, TLS, a server at its connection limit).
    AttemptFailed {
        endpoint: EndpointId,
        error: TransportError,
    },
    /// First connection to a profile without a pinned key (TOFU): store it in the profile.
    ServerKeyLearned {
        public_key: PublicKey,
        fingerprint: String,
    },
}
