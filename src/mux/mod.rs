//! Outgoing multiplexer: WFQ over chunks, bounded queues, control frames out of band.
//!
//! Logical messages are queued per priority level and cut into chunks lazily,
//! so one large `Bulk` message never blocks `Normal` traffic for longer than one chunk.
//!
//! `Stream` and `Bulk` chunks are also limited by a flow control window: at most
//! `window` payload bytes may be unacknowledged by the peer (`WindowUpdate`),
//! so socket buffers never hold more low priority data than that.
//! The window adapts to the measured queuing delay ([`delay`]) and never exceeds
//! the configured one.

mod delay;

use crate::error::TransportError;
use crate::frame::{ChunkHeader, ChunkKind, Priority, chunk_count, encode_chunk};
use crate::runtime::Instant;
use delay::DelayWindow;
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::pin::pin;
use tokio::sync::Notify;

/// Upper bound of queued control chunks; exceeding it means the peer floods us with pings.
const MAX_CONTROL_QUEUE: usize = 256;

struct OutMessage {
    kind: ChunkKind,
    priority: Priority,
    id: u32,
    payload: Vec<u8>,
    offset: usize,
}

struct State {
    control: VecDeque<Vec<u8>>,
    levels: [VecDeque<OutMessage>; Priority::COUNT],
    /// Remaining chunks per level (the bounded resource).
    used: [usize; Priority::COUNT],
    credits: [usize; Priority::COUNT],
    /// Flow controlled payload bytes sent but not yet acknowledged by the peer.
    in_flight: usize,
    /// Current flow window (adapts to the queuing delay).
    flow: DelayWindow,
    /// Flow controlled payload bytes received and not yet acknowledged to the peer.
    pending_ack: u64,
    /// No new data messages are accepted; queued data is still flushed.
    closing: bool,
    /// Everything is dropped.
    closed: bool,
}

fn weights() -> [usize; Priority::COUNT] {
    Priority::ALL.map(Priority::weight)
}

/// Shared outgoing queue of one connection.
pub(crate) struct Mux {
    state: Mutex<State>,
    writer_wake: Notify,
    space: Notify,
    chunk_size: usize,
    capacity: usize,
    max_message_size: usize,
    /// Configured (maximum) flow control window in bytes; 0 disables flow control.
    window: usize,
}

impl Mux {
    pub(crate) fn new(
        chunk_size: usize,
        capacity: usize,
        max_message_size: usize,
        window: usize,
    ) -> Self {
        Self {
            state: Mutex::new(State {
                control: VecDeque::new(),
                levels: Default::default(),
                used: [0; Priority::COUNT],
                credits: weights(),
                in_flight: 0,
                flow: DelayWindow::new(window, chunk_size),
                pending_ack: 0,
                closing: false,
                closed: false,
            }),
            writer_wake: Notify::new(),
            space: Notify::new(),
            chunk_size,
            capacity: capacity.max(1),
            max_message_size,
            window,
        }
    }

    /// Try to enqueue; `Ok(None)` means the message was queued, `Ok(Some(msg))` means no room.
    fn try_push(&self, msg: OutMessage) -> Result<Option<OutMessage>, TransportError> {
        let needed = chunk_count(msg.payload.len(), self.chunk_size);
        let level = msg.priority.index();
        {
            let mut state = self.state.lock();
            if state.closed || state.closing {
                return Err(TransportError::ConnectionLost);
            }
            // An empty level always accepts one message, so oversized messages cannot deadlock.
            if state.used[level] != 0 && state.used[level] + needed > self.capacity {
                return Ok(Some(msg));
            }
            state.used[level] += needed;
            state.levels[level].push_back(msg);
        }
        self.writer_wake.notify_one();
        Ok(None)
    }

    fn check_size(&self, len: usize) -> Result<(), TransportError> {
        if len > self.max_message_size {
            return Err(TransportError::MessageTooLarge {
                max: self.max_message_size,
            });
        }
        Ok(())
    }

    /// Queue a data message, waiting for room in its level (backpressure).
    pub(crate) async fn send(
        &self,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.check_size(payload.len())?;
        let mut msg = OutMessage {
            kind,
            priority,
            id,
            payload,
            offset: 0,
        };
        loop {
            let mut notified = pin!(self.space.notified());
            notified.as_mut().enable();
            match self.try_push(msg)? {
                None => return Ok(()),
                Some(back) => msg = back,
            }
            notified.await;
        }
    }

    /// Queue a data message without waiting; `BufferFull` if the level is full.
    #[cfg_attr(not(any(feature = "server", test)), allow(dead_code))]
    pub(crate) fn try_send(
        &self,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.check_size(payload.len())?;
        let msg = OutMessage {
            kind,
            priority,
            id,
            payload,
            offset: 0,
        };
        match self.try_push(msg)? {
            None => Ok(()),
            Some(_) => Err(TransportError::BufferFull),
        }
    }

    /// Queue a single-chunk control frame ahead of all data.
    pub(crate) fn send_control(
        &self,
        kind: ChunkKind,
        id: u32,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        if payload.len() > self.chunk_size {
            return Err(TransportError::MessageTooLarge {
                max: self.chunk_size,
            });
        }
        {
            let mut state = self.state.lock();
            if state.closed {
                return Err(TransportError::ConnectionLost);
            }
            if state.control.len() >= MAX_CONTROL_QUEUE {
                return Err(TransportError::Protocol("control queue overflow".into()));
            }
            let header = ChunkHeader::new(kind, Priority::RealTime, id, true);
            state.control.push_back(encode_chunk(&header, payload));
        }
        self.writer_wake.notify_one();
        Ok(())
    }

    /// Account `len` received payload bytes of a flow controlled chunk; they are acknowledged
    /// with the next `WindowUpdate`.
    pub(crate) fn record_received(&self, len: usize) {
        if len == 0 {
            return;
        }
        {
            let mut state = self.state.lock();
            if state.closed {
                return;
            }
            state.pending_ack = state.pending_ack.saturating_add(len as u64);
        }
        self.writer_wake.notify_one();
    }

    /// The peer acknowledged `len` payload bytes of flow controlled chunks.
    pub(crate) fn release(&self, len: u32) -> Result<(), TransportError> {
        {
            let mut state = self.state.lock();
            let len = len as usize;
            if len > state.in_flight {
                return Err(TransportError::Protocol(
                    "window update exceeds bytes in flight".into(),
                ));
            }
            if self.window != 0 {
                let in_flight = state.in_flight;
                state.flow.on_ack(len, in_flight, Instant::now());
            }
            state.in_flight -= len;
        }
        self.writer_wake.notify_one();
        Ok(())
    }

    /// Next plaintext chunk to write: control frames, then `WindowUpdate`, then WFQ over levels.
    pub(crate) fn next_chunk(&self) -> Option<Vec<u8>> {
        let chunk = {
            let mut state = self.state.lock();
            if state.closed {
                return None;
            }
            if let Some(control) = state.control.pop_front() {
                return Some(control);
            }
            if state.pending_ack > 0 {
                let ack = u32::try_from(state.pending_ack).unwrap_or(u32::MAX);
                state.pending_ack -= u64::from(ack);
                let header = ChunkHeader::new(ChunkKind::WindowUpdate, Priority::RealTime, 0, true);
                return Some(encode_chunk(&header, &ack.to_le_bytes()));
            }
            let level = self.pick_level(&mut state)?;
            let chunk_size = self.chunk_size;
            let queue = &mut state.levels[level];
            let msg = queue.front_mut()?;
            let end = if chunk_size == 0 {
                msg.payload.len()
            } else {
                (msg.offset + chunk_size).min(msg.payload.len())
            };
            let fin = end >= msg.payload.len();
            let header = ChunkHeader::new(msg.kind, msg.priority, msg.id, fin);
            let sent = end - msg.offset;
            let chunk = encode_chunk(&header, &msg.payload[msg.offset..end]);
            msg.offset = end;
            if fin {
                queue.pop_front();
            }
            if Priority::ALL[level].is_flow_controlled() {
                state.in_flight += sent;
                if self.window != 0 {
                    state.flow.on_sent(sent, Instant::now());
                }
            }
            state.used[level] = state.used[level].saturating_sub(1);
            chunk
        };
        self.space.notify_waiters();
        Some(chunk)
    }

    /// `true` if level `i` has a chunk that may be sent now (flow control permitting).
    fn ready(&self, state: &State, i: usize) -> bool {
        let Some(msg) = state.levels[i].front() else {
            return false;
        };
        if self.window == 0 || !Priority::ALL[i].is_flow_controlled() || state.in_flight == 0 {
            return true;
        }
        let remaining = msg.payload.len() - msg.offset;
        let next = if self.chunk_size == 0 {
            remaining
        } else {
            remaining.min(self.chunk_size)
        };
        state.in_flight + next <= state.flow.window()
    }

    fn pick_level(&self, state: &mut State) -> Option<usize> {
        if let Some(i) =
            (0..Priority::COUNT).find(|&i| state.credits[i] > 0 && self.ready(state, i))
        {
            state.credits[i] -= 1;
            return Some(i);
        }
        // Round finished (or only exhausted levels have data): start a new round.
        state.credits = weights();
        let i = (0..Priority::COUNT).find(|&i| self.ready(state, i))?;
        state.credits[i] -= 1;
        Some(i)
    }

    /// Future completing when the writer may have something new to send.
    pub(crate) async fn writer_notified(&self) {
        self.writer_wake.notified().await;
    }

    /// Stop accepting data; queued data is still delivered.
    pub(crate) fn begin_close(&self) {
        self.state.lock().closing = true;
        self.writer_wake.notify_one();
        self.space.notify_waiters();
    }

    pub(crate) fn is_closing(&self) -> bool {
        let state = self.state.lock();
        state.closing || state.closed
    }

    /// `true` when no control or data chunks are queued.
    pub(crate) fn is_drained(&self) -> bool {
        let state = self.state.lock();
        state.control.is_empty()
            && state.pending_ack == 0
            && state.levels.iter().all(VecDeque::is_empty)
    }

    /// Drop everything and fail all waiting senders.
    pub(crate) fn shutdown(&self) {
        {
            let mut state = self.state.lock();
            state.closed = true;
            state.control.clear();
            for level in state.levels.iter_mut() {
                level.clear();
            }
            state.used = [0; Priority::COUNT];
            state.in_flight = 0;
            state.flow.clear_in_flight();
            state.pending_ack = 0;
        }
        self.writer_wake.notify_one();
        self.space.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Assembled, Reassembler};

    fn drain(mux: &Mux) -> Result<Vec<ChunkHeader>, TransportError> {
        let mut out = Vec::new();
        while let Some(chunk) = mux.next_chunk() {
            out.push(ChunkHeader::parse(&chunk)?.0);
        }
        Ok(out)
    }

    #[test]
    fn wfq_weights_apply_to_chunks() -> Result<(), TransportError> {
        let mux = Mux::new(4, 1000, 1 << 20, 0);
        for (i, p) in Priority::ALL.iter().enumerate() {
            // One large message per level: 40 chunks each.
            mux.try_send(ChunkKind::Response, *p, i as u32 + 1, vec![0; 160])?;
        }
        let headers = drain(&mux)?;
        let first_round: Vec<Priority> = headers.iter().take(15).map(|h| h.priority).collect();
        let count = |p| first_round.iter().filter(|&&x| x == p).count();
        assert_eq!(count(Priority::RealTime), 8);
        assert_eq!(count(Priority::Normal), 4);
        assert_eq!(count(Priority::Stream), 2);
        assert_eq!(count(Priority::Bulk), 1);
        assert_eq!(headers.len(), 160);
        Ok(())
    }

    #[test]
    fn bulk_is_not_starved_and_normal_interleaves() -> Result<(), TransportError> {
        let mux = Mux::new(4, 1000, 1 << 20, 0);
        mux.try_send(ChunkKind::StreamItem, Priority::Bulk, 1, vec![0; 400])?;
        mux.try_send(ChunkKind::Response, Priority::Normal, 2, vec![0; 8])?;
        let headers = drain(&mux)?;
        // The normal message (2 chunks) completes within the first round.
        let normal_done = headers
            .iter()
            .position(|h| h.id == 2 && h.fin)
            .ok_or_else(|| TransportError::Protocol("normal message missing".into()))?;
        assert!(normal_done < 3);
        assert_eq!(headers.iter().filter(|h| h.id == 1).count(), 100);
        Ok(())
    }

    #[test]
    fn control_frames_jump_the_queue() -> Result<(), TransportError> {
        let mux = Mux::new(8, 1000, 1 << 20, 0);
        mux.try_send(ChunkKind::Response, Priority::Normal, 1, vec![0; 40])?;
        let _ = mux.next_chunk();
        mux.send_control(ChunkKind::Pong, 0, &1u64.to_le_bytes())?;
        let headers = drain(&mux)?;
        assert_eq!(headers[0].kind, ChunkKind::Pong);
        Ok(())
    }

    #[test]
    fn queue_capacity_is_counted_in_chunks() -> Result<(), TransportError> {
        let mux = Mux::new(4, 4, 1 << 20, 0);
        mux.try_send(ChunkKind::Event, Priority::Normal, 0, vec![0; 12])?; // 3 chunks
        assert_eq!(
            mux.try_send(ChunkKind::Event, Priority::Normal, 0, vec![0; 8]),
            Err(TransportError::BufferFull)
        );
        // Other levels are independent.
        mux.try_send(ChunkKind::Event, Priority::Bulk, 0, vec![0; 8])?;
        let _ = mux.next_chunk();
        let _ = mux.next_chunk();
        mux.try_send(ChunkKind::Event, Priority::Normal, 0, vec![0; 4])?;
        Ok(())
    }

    #[test]
    fn oversized_message_is_rejected_locally() {
        let mux = Mux::new(4, 4, 16, 0);
        assert_eq!(
            mux.try_send(ChunkKind::Event, Priority::Normal, 0, vec![0; 17]),
            Err(TransportError::MessageTooLarge { max: 16 })
        );
    }

    #[test]
    fn chunks_reassemble_to_original_messages() -> Result<(), TransportError> {
        let mux = Mux::new(5, 1000, 1 << 20, 0);
        let a: Vec<u8> = (0..=255).collect();
        let b: Vec<u8> = (0..33).collect();
        mux.try_send(ChunkKind::Response, Priority::Bulk, 1, a.clone())?;
        mux.try_send(ChunkKind::Event, Priority::RealTime, 0, b.clone())?;
        let mut r = Reassembler::new(1 << 20, 8);
        let mut out = Vec::new();
        while let Some(chunk) = mux.next_chunk() {
            let (h, p) = ChunkHeader::parse(&chunk)?;
            if let Some(Assembled::Message { payload, .. }) = r.feed(h, p)? {
                out.push(payload);
            }
        }
        assert_eq!(out, vec![b, a]);
        Ok(())
    }

    #[test]
    fn flow_window_limits_low_priority_in_flight() -> Result<(), TransportError> {
        let mux = Mux::new(4, 1000, 1 << 20, 8);
        mux.try_send(ChunkKind::StreamItem, Priority::Bulk, 1, vec![0; 40])?;
        let headers = drain(&mux)?;
        // Two 4-byte chunks fill the 8-byte window.
        assert_eq!(headers.len(), 2);
        // Normal traffic is not flow controlled.
        mux.try_send(ChunkKind::Response, Priority::Normal, 2, vec![0; 40])?;
        assert_eq!(drain(&mux)?.len(), 10);
        assert!(mux.release(9).is_err());
        mux.release(4)?;
        assert_eq!(drain(&mux)?.len(), 1);
        mux.release(8)?;
        assert_eq!(drain(&mux)?.len(), 2);
        Ok(())
    }

    #[test]
    fn oversized_chunk_passes_an_empty_window() -> Result<(), TransportError> {
        let mux = Mux::new(16, 1000, 1 << 20, 8);
        mux.try_send(ChunkKind::StreamItem, Priority::Stream, 1, vec![0; 20])?;
        assert_eq!(drain(&mux)?.len(), 1);
        mux.release(16)?;
        assert_eq!(drain(&mux)?.len(), 1);
        Ok(())
    }

    #[test]
    fn received_bytes_are_acknowledged_first() -> Result<(), TransportError> {
        let mux = Mux::new(4, 1000, 1 << 20, 0);
        mux.try_send(ChunkKind::Event, Priority::Normal, 0, vec![0; 4])?;
        mux.record_received(10);
        mux.record_received(6);
        assert!(!mux.is_drained());
        let chunk = mux
            .next_chunk()
            .ok_or_else(|| TransportError::Protocol("missing ack".into()))?;
        let (header, payload) = ChunkHeader::parse(&chunk)?;
        assert_eq!(header.kind, ChunkKind::WindowUpdate);
        assert_eq!(payload, 16u32.to_le_bytes());
        assert_eq!(drain(&mux)?[0].kind, ChunkKind::Event);
        Ok(())
    }

    #[tokio::test]
    async fn send_waits_for_space() -> Result<(), TransportError> {
        let mux = std::sync::Arc::new(Mux::new(4, 2, 1 << 20, 0));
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
        let mux = std::sync::Arc::new(Mux::new(4, 1, 1 << 20, 0));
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
