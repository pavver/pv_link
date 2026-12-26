//! Crate-internal blocking frame link abstraction shared by `WsStream` and `PushedLink`.

use super::ws::{WsRead, WsStream};
use crate::error::TransportError;
use pv_link_core::link::LinkMessage;
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Run `step` repeatedly until it yields `Some(value)` or `deadline` elapses.
pub(crate) fn drive_until<T>(
    deadline: Instant,
    mut step: impl FnMut(Duration) -> Result<Option<T>, TransportError>,
) -> Result<T, TransportError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::HandshakeFailed(
                "handshake timed out".into(),
            ));
        }
        if let Some(done) = step(remaining)? {
            return Ok(done);
        }
    }
}

/// Synchronous bidirectional frame link driven by the blocking setup and I/O thread.
pub(crate) trait FrameLink: Send {
    /// Wait up to `timeout` for the next message.
    ///
    /// Returns `Ok(None)` on timeout and `Err(_)` when the link is closed or fails.
    fn recv(&mut self, timeout: Duration) -> Result<Option<LinkMessage>, TransportError>;

    /// Send one frame over the link.
    fn send(&mut self, msg: LinkMessage) -> Result<(), TransportError>;

    /// Close the underlying transport; idempotent and best-effort.
    fn close(&mut self);
}

impl FrameLink for WsStream<TcpStream> {
    fn recv(&mut self, timeout: Duration) -> Result<Option<LinkMessage>, TransportError> {
        if timeout.is_zero() {
            return Ok(None);
        }
        self.set_read_timeout(Some(timeout))?;
        match self.read_step()? {
            WsRead::Message(msg) => Ok(Some(msg)),
            WsRead::Timeout => Ok(None),
            WsRead::Closed => Err(TransportError::ConnectionLost),
        }
    }

    fn send(&mut self, msg: LinkMessage) -> Result<(), TransportError> {
        self.send_message(&msg)
    }

    fn close(&mut self) {
        if let Err(e) = self.send_close() {
            tracing::debug!(error = %e, "failed to send ws close");
        }
        self.shutdown();
    }
}
