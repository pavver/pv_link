use super::LinkMessage;
use crate::error::TransportError;
use futures_util::{Sink, Stream};
use std::fmt::Display;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio_tungstenite::tungstenite::protocol::Message;

/// Adapter from any tungstenite-message socket (client stream, axum wrapper) to [`super::Link`].
pub(crate) struct TungsteniteLink<S> {
    inner: S,
}

impl<S> TungsteniteLink<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S, E> Stream for TungsteniteLink<S>
where
    S: Stream<Item = Result<Message, E>> + Unpin,
    E: Display,
{
    type Item = Result<LinkMessage, TransportError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            return match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Text(t)))) => {
                    Poll::Ready(Some(Ok(LinkMessage::Text(t.to_string()))))
                }
                Poll::Ready(Some(Ok(Message::Binary(b)))) => {
                    Poll::Ready(Some(Ok(LinkMessage::Binary(b.to_vec()))))
                }
                // WebSocket-level ping / pong are answered by tungstenite itself.
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => {
                    continue;
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => {
                    Poll::Ready(Some(Err(TransportError::ConnectionFailed(e.to_string()))))
                }
                Poll::Pending => Poll::Pending,
            };
        }
    }
}

impl<S, E> Sink<LinkMessage> for TungsteniteLink<S>
where
    S: Sink<Message, Error = E> + Unpin,
    E: Display,
{
    type Error = TransportError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_ready(cx).map_err(lost)
    }

    fn start_send(mut self: Pin<&mut Self>, item: LinkMessage) -> Result<(), Self::Error> {
        let msg = match item {
            LinkMessage::Text(t) => Message::Text(t.into()),
            LinkMessage::Binary(b) => Message::Binary(b.into()),
        };
        Pin::new(&mut self.inner).start_send(msg).map_err(lost)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx).map_err(lost)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx).map_err(lost)
    }
}

fn lost<E: Display>(e: E) -> TransportError {
    tracing::debug!(error = %e, "websocket send failed");
    TransportError::ConnectionLost
}

/// Open a client WebSocket.
#[cfg(feature = "ws")]
pub(crate) async fn connect(
    url: &str,
) -> Result<
    TungsteniteLink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    TransportError,
> {
    let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(crate::frame::MAX_LINK_MESSAGE))
        .max_frame_size(Some(crate::frame::MAX_LINK_MESSAGE));
    // Small requests and acks must not wait for Nagle + delayed ACK (~40 ms each).
    let disable_nagle = true;
    let (stream, _) =
        tokio_tungstenite::connect_async_with_config(url, Some(config), disable_nagle)
            .await
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    Ok(TungsteniteLink::new(stream))
}
