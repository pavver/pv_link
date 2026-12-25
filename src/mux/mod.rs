//! The outgoing multiplexer of a connection, shared by its senders and its writer task.
//!
//! Order, chunking and the flow window are `pv_link_core::mux`; this wrapper adds the lock,
//! the clock and the wakeups the core asks for: the writer wakes after each change to the
//! mux, waiting senders when a data chunk left or the mux closed.

use crate::error::TransportError;
use crate::frame::Message;
use crate::frame::{ChunkKind, Priority};
use crate::runtime::Clock;
use parking_lot::Mutex;
use pv_link_core::mux::{Chunk, Push};
use std::pin::pin;
use tokio::sync::Notify;

/// Shared outgoing queue of one connection.
pub(crate) struct Mux {
    inner: Mutex<pv_link_core::mux::Mux>,
    writer_wake: Notify,
    space: Notify,
    /// The connection's clock, for the timestamps handed to the core.
    clock: Clock,
}

impl Mux {
    pub(crate) fn new(
        chunk_size: usize,
        capacity: usize,
        max_message_size: usize,
        window: usize,
        clock: Clock,
    ) -> Self {
        Self {
            inner: Mutex::new(pv_link_core::mux::Mux::new(
                chunk_size,
                capacity,
                max_message_size,
                window,
            )),
            writer_wake: Notify::new(),
            space: Notify::new(),
            clock,
        }
    }

    fn push(&self, msg: Message) -> Result<Push, TransportError> {
        let push = self.inner.lock().push(msg)?;
        if push == Push::Queued {
            self.writer_wake.notify_one();
        }
        Ok(push)
    }

    /// Queue a data message, waiting for room in its level (backpressure).
    pub(crate) async fn send(
        &self,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        let mut msg = Message {
            kind,
            priority,
            id,
            payload,
        };
        loop {
            let mut notified = pin!(self.space.notified());
            notified.as_mut().enable();
            match self.push(msg)? {
                Push::Queued => return Ok(()),
                Push::Full(back) => msg = back,
            }
            notified.await;
        }
    }

    /// Queue a data message without waiting; `BufferFull` if the level is full.
    #[cfg(feature = "server")]
    pub(crate) fn try_send(
        &self,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        let msg = Message {
            kind,
            priority,
            id,
            payload,
        };
        match self.push(msg)? {
            Push::Queued => Ok(()),
            Push::Full(_) => Err(TransportError::BufferFull),
        }
    }

    /// Queue a single-chunk control frame ahead of all data.
    pub(crate) fn send_control(
        &self,
        kind: ChunkKind,
        id: u32,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        self.inner.lock().send_control(kind, id, payload)?;
        self.writer_wake.notify_one();
        Ok(())
    }

    /// Account `len` received payload bytes of a flow controlled chunk; they are acknowledged
    /// with the next `WindowUpdate`.
    pub(crate) fn record_received(&self, len: usize) {
        if self.inner.lock().record_received(len) {
            self.writer_wake.notify_one();
        }
    }

    /// The peer acknowledged `len` payload bytes of flow controlled chunks.
    pub(crate) fn release(&self, len: u32) -> Result<(), TransportError> {
        let now = self.clock.now();
        self.inner.lock().release(len, now)?;
        self.writer_wake.notify_one();
        Ok(())
    }

    /// Next plaintext chunk to write: control frames, then `WindowUpdate`, then WFQ over levels.
    pub(crate) fn next_chunk(&self) -> Option<Vec<u8>> {
        let now = self.clock.now();
        let chunk = self.inner.lock().next_chunk(now)?;
        if let Chunk::Data(_) = chunk {
            self.space.notify_waiters();
        }
        Some(chunk.into_bytes())
    }

    /// Future completing when the writer may have something new to send.
    pub(crate) async fn writer_notified(&self) {
        self.writer_wake.notified().await;
    }

    /// Stop accepting data; queued data is still delivered.
    pub(crate) fn begin_close(&self) {
        self.inner.lock().begin_close();
        self.writer_wake.notify_one();
        self.space.notify_waiters();
    }

    pub(crate) fn is_closing(&self) -> bool {
        self.inner.lock().is_closing()
    }

    /// `true` when no control or data chunks are queued.
    pub(crate) fn is_drained(&self) -> bool {
        self.inner.lock().is_drained()
    }

    /// Drop everything and fail all waiting senders.
    pub(crate) fn shutdown(&self) {
        self.inner.lock().shutdown();
        self.writer_wake.notify_one();
        self.space.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn send_waits_for_space() -> Result<(), TransportError> {
        let mux = std::sync::Arc::new(Mux::new(4, 2, 1 << 20, 0, Clock::start()));
        mux.send(ChunkKind::Event, Priority::Normal, 0, vec![0; 8])
            .await?;
        let waiter = {
            let mux = mux.clone();
            tokio::spawn(async move {
                mux.send(ChunkKind::Event, Priority::Normal, 0, vec![1; 4])
                    .await
            })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        let _ = mux.next_chunk();
        let _ = mux.next_chunk();
        waiter
            .await
            .map_err(|e| TransportError::Protocol(e.to_string()))??;
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_fails_waiting_senders() -> Result<(), TransportError> {
        let mux = std::sync::Arc::new(Mux::new(4, 1, 1 << 20, 0, Clock::start()));
        mux.send(ChunkKind::Event, Priority::Normal, 0, vec![0; 4])
            .await?;
        let waiter = {
            let mux = mux.clone();
            tokio::spawn(async move {
                mux.send(ChunkKind::Event, Priority::Normal, 0, vec![1; 4])
                    .await
            })
        };
        tokio::task::yield_now().await;
        mux.shutdown();
        let res = waiter
            .await
            .map_err(|e| TransportError::Protocol(e.to_string()))?;
        assert_eq!(res, Err(TransportError::ConnectionLost));
        Ok(())
    }
}
