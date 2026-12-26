//! Streamed response receiver shared by client and server.

use super::peer::CancelGuard;
use crate::error::TransportError;
use crate::runtime::BoxFuture;
use tokio::sync::{mpsc, oneshot};

/// Final outcome of a streamed response, delivered after its last item.
pub(crate) type StreamEnd = oneshot::Receiver<Result<(), TransportError>>;

/// Channels and cancellation guard produced when a streamed request is opened.
pub(crate) struct OpenedStream {
    pub(crate) rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) end: StreamEnd,
    pub(crate) guard: CancelGuard,
}

/// Items of a streamed response. Dropping it cancels the stream on the peer.
pub struct ResponseStream {
    open: Option<BoxFuture<'static, Result<OpenedStream, TransportError>>>,
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    end: Option<StreamEnd>,
    guard: Option<CancelGuard>,
    done: bool,
}

impl ResponseStream {
    pub(crate) fn new(open: BoxFuture<'static, Result<OpenedStream, TransportError>>) -> Self {
        Self {
            open: Some(open),
            rx: None,
            end: None,
            guard: None,
            done: false,
        }
    }

    /// Next item; `None` after a successful end, `Some(Err(_))` once on failure.
    pub async fn next(&mut self) -> Option<Result<Vec<u8>, TransportError>> {
        if self.done {
            return None;
        }
        if let Some(open) = self.open.take() {
            match open.await {
                Ok(opened) => {
                    self.rx = Some(opened.rx);
                    self.end = Some(opened.end);
                    self.guard = Some(opened.guard);
                }
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
        }
        if let Some(data) = self.rx.as_mut()?.recv().await {
            return Some(Ok(data));
        }
        // All items are consumed; the outcome tells a complete stream from a broken one.
        let outcome = match self.end.take() {
            Some(end) => end.await.unwrap_or(Err(TransportError::ConnectionLost)),
            None => Err(TransportError::ConnectionLost),
        };
        self.finish();
        outcome.err().map(Err)
    }

    fn finish(&mut self) {
        self.done = true;
        if let Some(mut guard) = self.guard.take() {
            guard.disarm();
        }
    }
}
