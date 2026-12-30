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
                // A peer that says why it closes (at its connection limit, say) is a failure
                // with that reason; a bare close is the end of the link.
                Poll::Ready(Some(Ok(Message::Close(Some(frame))))) => {
                    Poll::Ready(Some(Err(TransportError::ConnectionFailed(format!(
                        "closed by peer: {} {}",
                        u16::from(frame.code),
                        frame.reason
                    )))))
                }
                Poll::Ready(Some(Ok(Message::Close(None)))) | Poll::Ready(None) => {
                    Poll::Ready(None)
                }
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
    let tls = tokio_tungstenite::Connector::Rustls(tls_config());
    let (stream, _) = tokio_tungstenite::connect_async_tls_with_config(
        url,
        Some(config),
        disable_nagle,
        Some(tls),
    )
    .await
    .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    Ok(TungsteniteLink::new(stream))
}

/// The client TLS config of every `wss://` dial, built once: aws-lc-rs as the crypto provider, so a
/// process that enables another rustls provider (or none) still connects, and the system's roots
/// plus, with `tls-webpki-roots`, the Mozilla roots built into the binary.
#[cfg(feature = "ws")]
fn tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<std::sync::Arc<rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("aws-lc-rs supports rustls' safe default protocol versions")
                .with_root_certificates(trusted_roots())
                .with_no_client_auth();
            std::sync::Arc::new(config)
        })
        .clone()
}

/// The roots a server certificate may chain to; an empty set fails each handshake with the cause.
#[cfg(feature = "ws")]
fn trusted_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for error in &native.errors {
        tracing::warn!("system root certificates: {error}");
    }
    let (added, ignored) = roots.add_parsable_certificates(native.certs);
    tracing::debug!("system root certificates: {added} added, {ignored} ignored");
    #[cfg(feature = "tls-webpki-roots")]
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

#[cfg(all(test, feature = "ws"))]
mod tests {
    use super::*;

    #[cfg(feature = "tls-webpki-roots")]
    #[test]
    fn the_webpki_feature_trusts_the_built_in_roots() {
        assert!(trusted_roots().len() >= webpki_roots::TLS_SERVER_ROOTS.len());
    }

    #[cfg(not(feature = "tls-webpki-roots"))]
    #[test]
    fn without_the_webpki_feature_only_system_roots_are_trusted() {
        let system = rustls_native_certs::load_native_certs().certs.len();
        assert!(trusted_roots().len() <= system);
    }

    #[tokio::test]
    async fn a_wss_dial_fails_at_tls_instead_of_panicking() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback port binds");
        let port = listener.local_addr().expect("bound address").port();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.expect("one dial arrives");
            drop(socket);
        });

        let result = connect(&format!("wss://localhost:{port}/link")).await;

        assert!(
            matches!(result, Err(TransportError::ConnectionFailed(_))),
            "a dropped TLS handshake is a failed connection"
        );
        peer.await.expect("peer task ends");
    }
}
