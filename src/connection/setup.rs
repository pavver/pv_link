//! Link I/O around the core's setup machines: reading one message, giving up on a link,
//! and checking protocol names.

#[cfg(any(
    all(feature = "server", not(target_arch = "wasm32")),
    all(feature = "blocking", not(target_arch = "wasm32"))
))]
use crate::crypto::PublicKey;
use crate::error::TransportError;
#[cfg(feature = "ws")]
use crate::link::{Link, LinkMessage};
#[cfg(feature = "ws")]
use futures_util::{SinkExt, StreamExt};
#[cfg(any(
    all(feature = "server", not(target_arch = "wasm32")),
    all(feature = "blocking", not(target_arch = "wasm32"))
))]
use pv_link_core::setup::SetupError;

/// Convert a server setup step result, tracing auth rejections with the peer's key.
#[cfg(any(
    all(feature = "server", not(target_arch = "wasm32")),
    all(feature = "blocking", not(target_arch = "wasm32"))
))]
pub(crate) fn finish_server_step(
    step: Result<(), SetupError>,
    peer: Option<PublicKey>,
) -> Result<(), TransportError> {
    if let Err(error) = step {
        if let (SetupError::Rejected { .. }, Some(peer)) = (&error, peer) {
            tracing::debug!(peer = %peer, "authentication rejected");
        }
        return Err(error.into());
    }
    Ok(())
}

/// Close a link whose setup failed; the setup error is what the caller reports.
#[cfg(feature = "ws")]
pub(crate) async fn abandon<L: Link>(link: &mut L) {
    if let Err(e) = link.close().await {
        tracing::debug!(error = %e, "closing a link after a failed setup");
    }
}

/// The next message of the link; its end is `ConnectionLost`.
#[cfg(feature = "ws")]
pub(crate) async fn receive<L: Link>(link: &mut L) -> Result<LinkMessage, TransportError> {
    link.next()
        .await
        .unwrap_or(Err(TransportError::ConnectionLost))
}

/// Validate both application protocol name and version strings.
pub(crate) fn validate_protocol(name: &str, version: &str) -> Result<(), TransportError> {
    validate_protocol_string("protocol name", name)?;
    validate_protocol_string("protocol version", version)
}

/// Validate a protocol name or version: ASCII alphanumerics, `.`, `-`, `_`.
fn validate_protocol_string(what: &str, value: &str) -> Result<(), TransportError> {
    let valid = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(TransportError::InvalidConfig(format!(
            "{what} must be non-empty and contain only alphanumerics, '.', '-', '_': {value:?}"
        )))
    }
}
