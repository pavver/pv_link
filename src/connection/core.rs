//! One established connection: reader, writer and timer tasks driving `pv_link_core::session::Session`.

use super::{CloseInfo, ConnectionId, ConnectionLimits, RxCipher, TxCipher};
use crate::error::TransportError;
use crate::frame::{ChunkKind, CloseReason, Limits, Message, Priority};
use crate::link::{Link, LinkMessage};
use crate::runtime::{Clock, Duration, sleep_until, spawn_detached, timeout};
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use pv_link_core::mux::Push;
use pv_link_core::session::{Event, Session, Transmit};
use std::pin::pin;
use std::sync::Arc;
use tokio::sync::{Notify, mpsc, watch};
use tokio_util::sync::CancellationToken;

/// A complete inbound logical message (Ping / Pong / Close are handled by the core).
#[derive(Debug)]
pub(crate) enum Inbound {
    Message(Message),
    TooLarge { kind: ChunkKind, id: u32 },
}

/// Shared state of an established connection.
pub(crate) struct Core {
    id: ConnectionId,
    session: Mutex<Session>,
    closed: CancellationToken,
    rtt: watch::Sender<Option<Duration>>,
    clock: Clock,
    limits: ConnectionLimits,
    writer_wake: Notify,
    space: Notify,
    timer_wake: Notify,
}

impl Core {
    fn new(
        tx: TxCipher,
        rx: RxCipher,
        limits: ConnectionLimits,
        peer_limits: Limits,
        id: ConnectionId,
    ) -> Self {
        let (rtt, _) = watch::channel(None);
        let clock = Clock::start();
        let session = Session::new(tx, rx, limits.to_session_config(), peer_limits, clock.now());
        Self {
            id,
            session: Mutex::new(session),
            closed: CancellationToken::new(),
            rtt,
            clock,
            limits,
            writer_wake: Notify::new(),
            space: Notify::new(),
            timer_wake: Notify::new(),
        }
    }

    /// Spawn the connection tasks over an established, authenticated link.
    pub(crate) fn start<L: Link>(
        link: L,
        tx: TxCipher,
        rx: RxCipher,
        limits: ConnectionLimits,
        peer_limits: Limits,
        id: ConnectionId,
    ) -> (Arc<Core>, mpsc::Receiver<Inbound>) {
        let core = Arc::new(Self::new(tx, rx, limits, peer_limits, id));
        let (inbound_tx, inbound_rx) = mpsc::channel(limits.incoming_capacity.max(1));
        let (sink, stream) = link.split();
        spawn_detached(writer(Arc::clone(&core), sink));
        spawn_detached(reader(Arc::clone(&core), stream, inbound_tx));
        spawn_detached(timer(Arc::clone(&core)));
        (core, inbound_rx)
    }

    pub(crate) fn id(&self) -> ConnectionId {
        self.id
    }

    fn push(&self, msg: Message) -> Result<Push, TransportError> {
        let push = self.session.lock().push(msg)?;
        if push == Push::Queued {
            self.writer_wake.notify_one();
        }
        Ok(push)
    }

    /// Queue a data message, waiting for queue space.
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
            tokio::select! {
                _ = notified => {}
                _ = self.closed.cancelled() => return Err(TransportError::ConnectionLost),
            }
        }
    }

    /// Queue a data message or fail with `BufferFull`.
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

    /// Queue a control frame ahead of data (non-blocking).
    pub(crate) fn send_control(
        &self,
        kind: ChunkKind,
        id: u32,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        self.session.lock().send_control(kind, id, payload)?;
        self.writer_wake.notify_one();
        Ok(())
    }

    /// Graceful close: queued data is flushed, then `Close(reason)` is sent.
    /// Flushing is cut off after `heartbeat_timeout` if the peer does not read; sending the final
    /// `Close` and closing the link get one more `heartbeat_timeout`.
    pub(crate) fn close(&self, reason: CloseReason) {
        self.session.lock().close(reason, self.clock.now());
        self.writer_wake.notify_one();
        self.timer_wake.notify_one();
        self.space.notify_waiters();
    }

    /// Immediate close without flushing.
    #[cfg(test)]
    pub(crate) fn abort(&self, reason: CloseReason) {
        let is_closed = {
            let mut session = self.session.lock();
            session.abort(reason);
            session.is_closed()
        };
        self.sync_closed(is_closed);
    }

    pub(crate) fn is_open(&self) -> bool {
        self.session.lock().is_open()
    }

    pub(crate) async fn closed(&self) {
        self.closed.cancelled().await;
    }

    pub(crate) fn close_info(&self) -> Option<CloseInfo> {
        self.session.lock().close_info()
    }

    pub(crate) fn rtt(&self) -> watch::Receiver<Option<Duration>> {
        self.rtt.subscribe()
    }

    pub(crate) fn limits(&self) -> &ConnectionLimits {
        &self.limits
    }

    fn link_lost(&self) {
        let is_closed = {
            let mut session = self.session.lock();
            session.link_lost();
            session.is_closed()
        };
        self.sync_closed(is_closed);
    }

    fn poll_transmit(&self) -> (Result<Option<Transmit>, pv_link_core::Error>, bool) {
        let (tx, is_closed) = {
            let mut session = self.session.lock();
            let tx = session.poll_transmit(self.clock.now());
            (tx, session.is_closed())
        };
        self.sync_closed(is_closed);
        if let Ok(Some(Transmit::Chunk { freed: true, .. })) = &tx {
            self.space.notify_waiters();
        }
        (tx, is_closed)
    }

    /// Cancel `closed` and wake all waiters once the session has terminated.
    fn sync_closed(&self, is_closed: bool) {
        if is_closed {
            self.closed.cancel();
            self.space.notify_waiters();
            self.writer_wake.notify_one();
        }
    }
}

async fn writer<S>(core: Arc<Core>, mut sink: S)
where
    S: futures_util::Sink<LinkMessage, Error = TransportError> + Unpin,
{
    loop {
        let mut wake = pin!(core.writer_wake.notified());
        wake.as_mut().enable();
        let (tx, is_closed) = core.poll_transmit();
        match tx {
            Err(e) => {
                tracing::warn!(connection = %core.id, error = %e, "encrypt failed");
                break;
            }
            Ok(Some(Transmit::Chunk { bytes, .. })) => {
                let sent = tokio::select! {
                    res = sink.send(LinkMessage::Binary(bytes)) => res,
                    _ = core.closed.cancelled() => break,
                };
                if sent.is_err() {
                    core.link_lost();
                    break;
                }
            }
            Ok(Some(Transmit::Last(bytes))) => {
                finish(&core, &mut sink, bytes).await;
                break;
            }
            Ok(None) => {
                if is_closed {
                    break;
                }
                tokio::select! {
                    _ = wake => {}
                    _ = core.closed.cancelled() => break,
                }
            }
        }
    }
    tracing::trace!(connection = %core.id, "writer finished");
}

/// Send the final `Close` and close the link, bounded by `heartbeat_timeout`.
async fn finish<S>(core: &Core, sink: &mut S, bytes: Vec<u8>)
where
    S: futures_util::Sink<LinkMessage, Error = TransportError> + Unpin,
{
    let finish = async {
        if let Err(e) = sink.send(LinkMessage::Binary(bytes)).await {
            tracing::debug!(error = %e, "failed to send close");
        }
        if let Err(e) = sink.close().await {
            tracing::debug!(error = %e, "failed to close the link");
        }
    };
    if timeout(core.limits.heartbeat_timeout, finish)
        .await
        .is_err()
    {
        tracing::debug!(connection = %core.id, "graceful close timed out");
    }
}

async fn reader<S>(core: Arc<Core>, mut stream: S, inbound: mpsc::Sender<Inbound>)
where
    S: futures_util::Stream<Item = Result<LinkMessage, TransportError>> + Unpin,
{
    loop {
        let msg = tokio::select! {
            msg = stream.next() => msg,
            _ = core.closed.cancelled() => break,
        };
        let msg = match msg {
            Some(Ok(msg)) => msg,
            Some(Err(e)) => {
                tracing::debug!(connection = %core.id, error = %e, "link error");
                core.link_lost();
                break;
            }
            None => {
                core.link_lost();
                break;
            }
        };
        let (result, events, is_closed) = {
            let mut session = core.session.lock();
            let result = session.on_message(msg, core.clock.now());
            let events: Vec<Event> = std::iter::from_fn(|| session.poll_event()).collect();
            (result, events, session.is_closed())
        };
        core.sync_closed(is_closed);
        if let Err(e) = result {
            tracing::warn!(connection = %core.id, error = %e, "closing connection");
        }
        core.writer_wake.notify_one();
        core.timer_wake.notify_one();
        if !deliver_events(&core, &inbound, events).await {
            core.link_lost();
            break;
        }
        if is_closed {
            break;
        }
    }
    tracing::trace!(connection = %core.id, "reader finished");
}

async fn deliver_events(core: &Core, inbound: &mpsc::Sender<Inbound>, events: Vec<Event>) -> bool {
    for event in events {
        if let Some(item) = to_inbound(core, event)
            && !send_inbound(core, inbound, item).await
        {
            return false;
        }
    }
    true
}

/// Turn a session event into what the application receives; RTT and close are handled here.
fn to_inbound(core: &Core, event: Event) -> Option<Inbound> {
    match event {
        Event::Message(msg) => Some(Inbound::Message(msg)),
        Event::TooLarge { kind, id } => Some(Inbound::TooLarge { kind, id }),
        Event::Rtt(d) => {
            core.rtt.send_replace(Some(d));
            None
        }
        Event::Closed(Some(info)) if info.by_peer => {
            tracing::debug!(connection = %core.id, reason = ?info.reason, "peer closed connection");
            None
        }
        Event::Closed(_) => None,
    }
}

/// Hand `item` on, waiting for room; delivery is tried first, so what was read before a close
/// is not lost to it.
async fn send_inbound(core: &Core, inbound: &mpsc::Sender<Inbound>, item: Inbound) -> bool {
    tokio::select! {
        biased;
        res = inbound.send(item) => res.is_ok(),
        _ = core.closed.cancelled() => false,
    }
}

async fn timer(core: Arc<Core>) {
    loop {
        let mut wake = pin!(core.timer_wake.notified());
        wake.as_mut().enable();
        let Some(deadline) = core.session.lock().next_timeout() else {
            return;
        };
        let expired = tokio::select! {
            _ = sleep_until(core.clock.instant(deadline)) => true,
            _ = wake => false,
            _ = core.closed.cancelled() => return,
        };
        if !expired {
            continue;
        }
        let (is_closed, info) = {
            let mut session = core.session.lock();
            session.on_timeout(core.clock.now());
            (session.is_closed(), session.close_info())
        };
        core.sync_closed(is_closed);
        if is_closed
            && let Some(info) = info
            && info.reason == CloseReason::Timeout
        {
            tracing::debug!(connection = %core.id, "heartbeat timeout");
        }
        core.writer_wake.notify_one();
        if is_closed {
            return;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn test_core(chunk_size: usize, queue_capacity: usize) -> Result<Arc<Core>, TransportError> {
        Ok(test_pair(chunk_size, queue_capacity)?.0)
    }

    /// A connection core and the peer's session on the other end of the same Noise handshake.
    pub(crate) fn test_pair(
        chunk_size: usize,
        queue_capacity: usize,
    ) -> Result<(Arc<Core>, Session), TransportError> {
        let ((tx, rx), (peer_tx, peer_rx)) = crate::connection::test_cipher_pair();
        let limits = ConnectionLimits {
            chunk_size,
            max_message_size: 1 << 20,
            max_partial_messages: 8,
            queue_capacity,
            incoming_capacity: 8,
            flow_window: 0,
            heartbeat_interval: Duration::from_secs(30),
            heartbeat_timeout: Duration::from_secs(10),
        };
        let core = Arc::new(Core::new(
            tx,
            rx,
            limits,
            limits.to_limits(),
            ConnectionId::next(),
        ));
        let peer = Session::new(
            peer_tx,
            peer_rx,
            limits.to_session_config(),
            limits.to_limits(),
            core.clock.now(),
        );
        Ok((core, peer))
    }

    /// Everything `core` has queued so far, as the peer on the other end receives it.
    pub(crate) fn delivered(core: &Core, peer: &mut Session) -> Vec<Event> {
        let mut events = Vec::new();
        while let (Ok(Some(Transmit::Chunk { bytes, .. })), _) = core.poll_transmit() {
            peer.on_message(LinkMessage::Binary(bytes), core.clock.now())
                .expect("the peer reads what the core seals");
            events.extend(std::iter::from_fn(|| peer.poll_event()));
        }
        events
    }

    #[tokio::test]
    async fn a_message_read_before_the_close_is_still_handed_on() -> Result<(), TransportError> {
        // The race is a coin toss per run, so one run proves little: try many fresh pairs.
        for _ in 0..32 {
            let (core, _peer) = test_pair(64, 4)?;
            let (inbound, mut rx) = mpsc::channel(4);
            core.abort(CloseReason::Normal);
            let message = Message {
                kind: ChunkKind::Event,
                priority: Priority::Normal,
                id: 0,
                payload: b"last words".to_vec(),
            };
            assert!(deliver_events(&core, &inbound, vec![Event::Message(message)]).await);
            assert!(matches!(
                rx.try_recv(),
                Ok(Inbound::Message(m)) if m.payload == b"last words"
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_dropped_inbound_receiver_ends_the_connection() -> Result<(), TransportError> {
        let (core, mut peer) = test_pair(64, 4)?;
        let msg = Message {
            kind: ChunkKind::Event,
            priority: Priority::Normal,
            id: 0,
            payload: b"hi".to_vec(),
        };
        peer.push(msg)?;
        let Some(Transmit::Chunk { bytes, .. }) = peer.poll_transmit(core.clock.now())? else {
            panic!("the peer should send one data chunk");
        };
        let link = futures_util::stream::iter([Ok(LinkMessage::Binary(bytes))])
            .chain(futures_util::stream::pending());
        let (inbound_tx, inbound_rx) = mpsc::channel(1);
        drop(inbound_rx);
        reader(Arc::clone(&core), link, inbound_tx).await;
        assert!(core.closed.is_cancelled());
        Ok(())
    }

    #[tokio::test]
    async fn send_waits_for_space() -> Result<(), TransportError> {
        let core = test_core(4, 2)?;
        core.send(ChunkKind::Event, Priority::Normal, 0, vec![0; 8])
            .await?;
        let waiter = {
            let core = Arc::clone(&core);
            tokio::spawn(async move {
                core.send(ChunkKind::Event, Priority::Normal, 0, vec![1; 4])
                    .await
            })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        let (first, _) = core.poll_transmit();
        assert!(first?.is_some());
        let (second, _) = core.poll_transmit();
        assert!(second?.is_some());
        waiter
            .await
            .map_err(|e| TransportError::Protocol(e.to_string()))??;
        Ok(())
    }

    #[tokio::test]
    async fn abort_fails_waiting_senders() -> Result<(), TransportError> {
        let core = test_core(4, 1)?;
        core.send(ChunkKind::Event, Priority::Normal, 0, vec![0; 4])
            .await?;
        let waiter = {
            let core = Arc::clone(&core);
            tokio::spawn(async move {
                core.send(ChunkKind::Event, Priority::Normal, 0, vec![1; 4])
                    .await
            })
        };
        tokio::task::yield_now().await;
        core.abort(CloseReason::Normal);
        let res = waiter
            .await
            .map_err(|e| TransportError::Protocol(e.to_string()))?;
        assert_eq!(res, Err(TransportError::ConnectionLost));
        Ok(())
    }

    #[test]
    fn a_closing_connection_is_no_longer_open() -> Result<(), TransportError> {
        let core = test_core(4, 1)?;
        assert!(core.is_open());
        core.close(CloseReason::Normal);
        assert!(!core.is_open());
        Ok(())
    }

    #[cfg(feature = "server")]
    #[test]
    fn try_send_returns_buffer_full_when_queue_is_full() -> Result<(), TransportError> {
        let core = test_core(4, 1)?;
        core.try_send(ChunkKind::Event, Priority::Normal, 0, vec![0; 4])?;
        let res = core.try_send(ChunkKind::Event, Priority::Normal, 0, vec![1; 4]);
        assert_eq!(res, Err(TransportError::BufferFull));
        Ok(())
    }
}
