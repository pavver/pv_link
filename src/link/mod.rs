//! WebSocket links: native (tokio-tungstenite) and browser (gloo-net) behind one trait.

use crate::error::TransportError;
use crate::runtime::MaybeSend;
use futures_util::{Sink, Stream};

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(target_arch = "wasm32")]
mod wasm;

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub(crate) use native::TungsteniteLink;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::connect;
#[cfg(target_arch = "wasm32")]
pub(crate) use wasm::connect;

/// One WebSocket message as seen by the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkMessage {
    Text(String),
    Binary(Vec<u8>),
}

/// Bidirectional message link. The stream ends when the socket is closed.
pub(crate) trait Link:
    Stream<Item = Result<LinkMessage, TransportError>>
    + Sink<LinkMessage, Error = TransportError>
    + Unpin
    + MaybeSend
    + 'static
{
}

impl<T> Link for T where
    T: Stream<Item = Result<LinkMessage, TransportError>>
        + Sink<LinkMessage, Error = TransportError>
        + Unpin
        + MaybeSend
        + 'static
{
}

/// Validate a `ws://` / `wss://` URL.
pub(crate) fn validate_url(url: &str) -> Result<(), TransportError> {
    let parsed = url::Url::parse(url).map_err(|_| TransportError::InvalidUrl(url.to_string()))?;
    match parsed.scheme() {
        "ws" | "wss" => Ok(()),
        _ => Err(TransportError::InvalidUrl(url.to_string())),
    }
}
