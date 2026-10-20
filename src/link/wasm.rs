use super::LinkMessage;
use crate::error::TransportError;
use futures_util::{Sink, Stream};
use gloo_net::websocket::{Message, futures::WebSocket};
use std::pin::Pin;
use std::task::{Context, Poll};

/// Browser WebSocket link.
pub(crate) struct GlooLink {
    inner: WebSocket,
}

impl Stream for GlooLink {
    type Item = Result<LinkMessage, TransportError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Ready(Some(Ok(Message::Text(t)))) => Poll::Ready(Some(Ok(LinkMessage::Text(t)))),
            Poll::Ready(Some(Ok(Message::Bytes(b)))) => {
                Poll::Ready(Some(Ok(LinkMessage::Binary(b))))
            }
            Poll::Ready(Some(Err(e))) => {
                Poll::Ready(Some(Err(TransportError::ConnectionFailed(e.to_string()))))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Sink<LinkMessage> for GlooLink {
    type Error = TransportError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_ready(cx)
            .map_err(|_| TransportError::ConnectionLost)
    }

    fn start_send(mut self: Pin<&mut Self>, item: LinkMessage) -> Result<(), Self::Error> {
        let msg = match item {
            LinkMessage::Text(t) => Message::Text(t),
            LinkMessage::Binary(b) => Message::Bytes(b),
        };
        Pin::new(&mut self.inner)
            .start_send(msg)
            .map_err(|_| TransportError::ConnectionLost)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_flush(cx)
            .map_err(|_| TransportError::ConnectionLost)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner)
            .poll_close(cx)
            .map_err(|_| TransportError::ConnectionLost)
    }
}

/// Open a browser WebSocket. Connection errors surface on the first send / receive.
pub(crate) async fn connect(url: &str) -> Result<GlooLink, TransportError> {
    let inner =
        WebSocket::open(url).map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    Ok(GlooLink { inner })
}
