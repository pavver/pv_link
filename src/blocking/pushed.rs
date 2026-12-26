//! Pushed frame link for server-side blocking connections driven by external WebSocket callbacks.

use super::link::FrameLink;
use crate::error::TransportError;
use parking_lot::{Condvar, Mutex};
use pv_link_core::link::LinkMessage;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Outbound WebSocket sink implemented by an external host (such as ESP-IDF `httpd`).
pub trait FrameSink: Send + Sync {
    /// Send a binary WebSocket frame to the peer.
    fn send_binary(&self, bytes: &[u8]) -> std::io::Result<()>;

    /// Send a text WebSocket frame to the peer (used for the initial version exchange).
    fn send_text(&self, text: &str) -> std::io::Result<()>;

    /// Close the underlying WebSocket session.
    fn close(&self);
}

struct PushedQueue {
    items: VecDeque<LinkMessage>,
    capacity: usize,
    disconnected: bool,
}

struct PushedState {
    queue: Mutex<PushedQueue>,
    ready: Condvar,
}

impl PushedState {
    fn new(capacity: usize) -> Arc<Self> {
        let cap = capacity.max(1);
        Arc::new(Self {
            queue: Mutex::new(PushedQueue {
                items: VecDeque::with_capacity(cap.min(64)),
                capacity: cap,
                disconnected: false,
            }),
            ready: Condvar::new(),
        })
    }

    fn push(&self, msg: LinkMessage) -> Result<(), TransportError> {
        let mut q = self.queue.lock();
        if q.disconnected {
            return Err(TransportError::ConnectionLost);
        }
        if q.items.len() >= q.capacity {
            return Err(TransportError::BufferFull);
        }
        q.items.push_back(msg);
        self.ready.notify_one();
        Ok(())
    }

    fn mark_disconnected(&self) {
        let mut q = self.queue.lock();
        if !q.disconnected {
            q.disconnected = true;
            self.ready.notify_all();
        }
    }
}

struct FeederGuard {
    state: Arc<PushedState>,
}

impl Drop for FeederGuard {
    fn drop(&mut self) {
        self.state.mark_disconnected();
    }
}

/// Non-blocking inbound frame feeder for a server-side [`BlockingConnection`](super::BlockingConnection).
///
/// Cheap to clone and `Send + Sync`. Dropping the last clone automatically marks the link
/// disconnected.
#[derive(Clone)]
pub struct FrameFeeder {
    guard: Arc<FeederGuard>,
}

impl std::fmt::Debug for FrameFeeder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameFeeder").finish_non_exhaustive()
    }
}

impl FrameFeeder {
    /// Enqueue one received binary WebSocket frame without blocking.
    ///
    /// Returns [`TransportError::BufferFull`] when the bounded queue is full, or
    /// [`TransportError::ConnectionLost`] once disconnected.
    pub fn feed(&self, bytes: Vec<u8>) -> Result<(), TransportError> {
        self.guard.state.push(LinkMessage::Binary(bytes))
    }

    /// Enqueue one received text WebSocket frame without blocking (used for version exchange).
    ///
    /// Returns [`TransportError::BufferFull`] when the bounded queue is full, or
    /// [`TransportError::ConnectionLost`] once disconnected.
    pub fn feed_text(&self, text: String) -> Result<(), TransportError> {
        self.guard.state.push(LinkMessage::Text(text))
    }

    /// Signal that the underlying WebSocket closed. Never blocks.
    pub fn disconnected(&self) {
        self.guard.state.mark_disconnected();
    }
}

/// Crate-internal [`FrameLink`] receiving from a [`FrameFeeder`] and writing to a [`FrameSink`].
pub(crate) struct PushedLink {
    state: Arc<PushedState>,
    sink: Box<dyn FrameSink>,
    closed: bool,
}

/// Create a linked `(FrameFeeder, PushedLink)` pair backed by a bounded queue of `capacity` frames.
pub(crate) fn pushed_pair(sink: Box<dyn FrameSink>, capacity: usize) -> (FrameFeeder, PushedLink) {
    let state = PushedState::new(capacity);
    let feeder = FrameFeeder {
        guard: Arc::new(FeederGuard {
            state: Arc::clone(&state),
        }),
    };
    let link = PushedLink {
        state,
        sink,
        closed: false,
    };
    (feeder, link)
}

impl FrameLink for PushedLink {
    fn recv(&mut self, timeout: Duration) -> Result<Option<LinkMessage>, TransportError> {
        let mut q = self.state.queue.lock();
        if let Some(msg) = q.items.pop_front() {
            return Ok(Some(msg));
        }
        if q.disconnected {
            return Err(TransportError::ConnectionLost);
        }
        if timeout.is_zero() {
            return Ok(None);
        }
        let deadline = Instant::now() + timeout;
        loop {
            let res = self.state.ready.wait_until(&mut q, deadline);
            if let Some(msg) = q.items.pop_front() {
                return Ok(Some(msg));
            }
            if q.disconnected {
                return Err(TransportError::ConnectionLost);
            }
            if res.timed_out() {
                return Ok(None);
            }
        }
    }

    fn send(&mut self, msg: LinkMessage) -> Result<(), TransportError> {
        let res = match msg {
            LinkMessage::Binary(bytes) => self.sink.send_binary(&bytes),
            LinkMessage::Text(text) => self.sink.send_text(&text),
        };
        res.map_err(|e| {
            tracing::debug!(error = %e, "pushed frame sink write failed");
            TransportError::ConnectionLost
        })
    }

    fn close(&mut self) {
        if !self.closed {
            self.closed = true;
            self.state.mark_disconnected();
            self.sink.close();
        }
    }
}

impl Drop for PushedLink {
    fn drop(&mut self) {
        self.state.mark_disconnected();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct TestSinkState {
        sent: Mutex<Vec<LinkMessage>>,
        fail_writes: AtomicBool,
        closed: AtomicUsize,
    }

    struct TestSink {
        state: Arc<TestSinkState>,
    }

    impl TestSink {
        fn new() -> (Box<Self>, Arc<TestSinkState>) {
            let state = Arc::new(TestSinkState {
                sent: Mutex::new(Vec::new()),
                fail_writes: AtomicBool::new(false),
                closed: AtomicUsize::new(0),
            });
            let sink = Box::new(Self {
                state: Arc::clone(&state),
            });
            (sink, state)
        }

        fn record(&self, msg: LinkMessage) -> std::io::Result<()> {
            if self.state.fail_writes.load(Ordering::SeqCst) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "sink broken",
                ));
            }
            self.state.sent.lock().push(msg);
            Ok(())
        }
    }

    impl FrameSink for TestSink {
        fn send_binary(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.record(LinkMessage::Binary(bytes.to_vec()))
        }

        fn send_text(&self, text: &str) -> std::io::Result<()> {
            self.record(LinkMessage::Text(text.to_string()))
        }

        fn close(&self) {
            self.state.closed.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn feed_and_recv_round_trip_text_binary_and_timeout() -> Result<(), TransportError> {
        let (sink, _) = TestSink::new();
        let (feeder, mut link) = pushed_pair(sink, 4);

        assert_eq!(link.recv(Duration::from_millis(10))?, None);

        feeder.feed_text("APP 1 t2".into())?;
        feeder.feed(vec![1, 2, 3])?;

        assert_eq!(
            link.recv(Duration::from_millis(50))?,
            Some(LinkMessage::Text("APP 1 t2".into()))
        );
        assert_eq!(
            link.recv(Duration::from_millis(50))?,
            Some(LinkMessage::Binary(vec![1, 2, 3]))
        );
        Ok(())
    }

    #[test]
    fn full_queue_returns_buffer_full_without_blocking() -> Result<(), TransportError> {
        let (sink, _) = TestSink::new();
        let (feeder, mut link) = pushed_pair(sink, 2);

        feeder.feed(vec![1])?;
        feeder.feed(vec![2])?;
        assert_eq!(feeder.feed(vec![3]), Err(TransportError::BufferFull));

        // Draining one frees a slot.
        assert_eq!(
            link.recv(Duration::from_millis(50))?,
            Some(LinkMessage::Binary(vec![1]))
        );
        feeder.feed(vec![3])?;
        assert_eq!(
            link.recv(Duration::from_millis(50))?,
            Some(LinkMessage::Binary(vec![2]))
        );
        assert_eq!(
            link.recv(Duration::from_millis(50))?,
            Some(LinkMessage::Binary(vec![3]))
        );
        Ok(())
    }

    #[test]
    fn disconnected_wakes_receiver_and_rejects_future_feeds() -> Result<(), TransportError> {
        let (sink, _) = TestSink::new();
        let (feeder, mut link) = pushed_pair(sink, 2);

        // Even when the queue is full, disconnected() succeeds without blocking.
        feeder.feed(vec![9])?;
        feeder.feed(vec![10])?;
        feeder.disconnected();

        // Queued frames are drained before ConnectionLost is reported.
        assert_eq!(
            link.recv(Duration::from_millis(50))?,
            Some(LinkMessage::Binary(vec![9]))
        );
        assert_eq!(
            link.recv(Duration::from_millis(50))?,
            Some(LinkMessage::Binary(vec![10]))
        );
        assert_eq!(
            link.recv(Duration::from_millis(50)),
            Err(TransportError::ConnectionLost)
        );
        assert_eq!(feeder.feed(vec![11]), Err(TransportError::ConnectionLost));
        Ok(())
    }

    #[test]
    fn feeding_a_link_that_is_gone_fails() {
        let (sink, _) = TestSink::new();
        let (feeder, link) = pushed_pair(sink, 2);
        drop(link);
        assert_eq!(
            feeder.feed(b"x".to_vec()),
            Err(TransportError::ConnectionLost)
        );
    }

    #[test]
    fn a_feeder_names_itself_in_debug_output() {
        let (sink, _) = TestSink::new();
        let (feeder, _link) = pushed_pair(sink, 2);
        assert!(format!("{feeder:?}").contains("FrameFeeder"));
    }

    #[test]
    fn dropping_last_feeder_wakes_blocked_recv() {
        let (sink, _) = TestSink::new();
        let (feeder, mut link) = pushed_pair(sink, 2);
        let clone = feeder.clone();

        let t = std::thread::spawn(move || link.recv(Duration::from_secs(2)));
        std::thread::sleep(Duration::from_millis(15));
        drop(feeder);
        drop(clone);

        let res = t.join().expect("recv thread");
        assert_eq!(res, Err(TransportError::ConnectionLost));
    }

    #[test]
    fn sink_send_errors_and_idempotent_close() -> Result<(), TransportError> {
        let (sink, state) = TestSink::new();
        let (feeder, mut link) = pushed_pair(sink, 2);

        link.send(LinkMessage::Text("PROTOCOL_ACCEPTED".into()))?;
        link.send(LinkMessage::Binary(vec![0xAA]))?;
        assert_eq!(
            *state.sent.lock(),
            vec![
                LinkMessage::Text("PROTOCOL_ACCEPTED".into()),
                LinkMessage::Binary(vec![0xAA]),
            ]
        );

        state.fail_writes.store(true, Ordering::SeqCst);
        assert_eq!(
            link.send(LinkMessage::Binary(vec![0xBB])),
            Err(TransportError::ConnectionLost)
        );
        assert_eq!(
            link.send(LinkMessage::Text("x".into())),
            Err(TransportError::ConnectionLost)
        );

        link.close();
        link.close();
        assert_eq!(state.closed.load(Ordering::SeqCst), 1);
        assert_eq!(feeder.feed(vec![1]), Err(TransportError::ConnectionLost));
        Ok(())
    }
}
