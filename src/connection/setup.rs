//! Link I/O around the core's setup machines: reading one message, giving up on a link,
//! and checking protocol names.

use crate::error::TransportError;
use crate::link::{Link, LinkMessage};
use futures_util::{SinkExt, StreamExt};

/// Close a link whose setup failed; the setup error is what the caller reports.
pub(crate) async fn abandon<L: Link>(link: &mut L) {
    if let Err(e) = link.close().await {
        tracing::debug!(error = %e, "closing a link after a failed setup");
    }
}

/// The next message of the link; its end is `ConnectionLost`.
pub(crate) async fn receive<L: Link>(link: &mut L) -> Result<LinkMessage, TransportError> {
    link.next()
        .await
        .unwrap_or(Err(TransportError::ConnectionLost))
}

/// Validate a protocol name or version: ASCII alphanumerics, `.`, `-`, `_`.
pub(crate) fn validate_protocol_string(what: &str, value: &str) -> Result<(), TransportError> {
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
