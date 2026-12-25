//! One established connection: reader task, writer task, heartbeat and RTT.

use super::cipher::{RxCipher, TxCipher};
use super::{ConnectionId, ConnectionLimits};
use crate::error::TransportError;
use crate::frame::{
    Assembled, ChunkHeader, ChunkKind, CloseReason, Priority, Reassembler, encode_chunk,
};
use crate::link::{Link, LinkMessage};
use crate::mux::Mux;
use crate::runtime::{Duration, Instant, sleep, sleep_until, spawn_detached};
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

/// A complete inbound logical message (Ping / Pong / Close are handled by the core).
#[derive(Debug)]
pub(crate) enum Inbound {
    Message {
        kind: ChunkKind,
        #[cfg(feature = "server")]
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    },
    TooLarge {
        kind: ChunkKind,
        id: u32,
    },
}

/// Why and by whom a connection was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloseInfo {
    pub reason: CloseReason,
    /// `true` if the peer sent the `Close` frame.
    pub by_peer: bool,
}

/// Shared state of an established connection.
pub(crate) struct Core {
    id: ConnectionId,
    mux: Mux,
    closed: CancellationToken,
    close_info: Mutex<Option<CloseInfo>>,
    rtt: watch::Sender<Option<Duration>>,
    start: Instant,
    last_rx_ms: AtomicU64,
    rx_count: AtomicU64,
    limits: ConnectionLimits,
}

impl Core {
    /// Spawn the connection tasks over an established, authenticated link.
    pub(crate) fn start<L: Link>(
        link: L,
        tx: TxCipher,
        rx: RxCipher,
        limits: ConnectionLimits,
        id: ConnectionId,
    ) -> (Arc<Core>, mpsc::Receiver<Inbound>) {
        let (rtt, _) = watch::channel(None);
        let core = Arc::new(Core {
            id,
            mux: Mux::new(
                limits.chunk_size,
                limits.queue_capacity,
                limits.max_message_size,
                limits.flow_window,
            ),
            closed: CancellationToken::new(),
            close_info: Mutex::new(None),
            rtt,
            start: Instant::now(),
            last_rx_ms: AtomicU64::new(0),
            rx_count: AtomicU64::new(0),
            limits,
        });
        let (inbound_tx, inbound_rx) = mpsc::channel(limits.incoming_capacity.max(1));
        let (sink, stream) = link.split();
        spawn_detached(writer(Arc::clone(&core), sink, tx));
        spawn_detached(reader(Arc::clone(&core), stream, rx, inbound_tx));
        spawn_detached(heartbeat(Arc::clone(&core)));
        (core, inbound_rx)
    }

    pub(crate) fn id(&self) -> ConnectionId {
        self.id
    }

    /// Queue a data message, waiting for queue space.
    pub(crate) async fn send(
        &self,
        kind: ChunkKind,
        priority: Priority,
        id: u32,
        payload: Vec<u8>,
    ) -> Result<(), TransportError> {
        tokio::select! {
            res = self.mux.send(kind, priority, id, payload) => res,
            _ = self.closed.cancelled() => Err(TransportError::ConnectionLost),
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
        self.mux.try_send(kind, priority, id, payload)
    }

    /// Queue a control frame ahead of data (non-blocking).
    pub(crate) fn send_control(
        &self,
        kind: ChunkKind,
        id: u32,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        self.mux.send_control(kind, id, payload)
    }

    /// Graceful close: queued data is flushed, then `Close(reason)` is sent.
    /// Forced after `heartbeat_timeout` if the peer does not read.
    pub(crate) fn close(self: &Arc<Self>, reason: CloseReason) {
        if self.closed.is_cancelled() || self.mux.is_closing() {
            return;
        }
        self.record_close(reason, false);
        self.mux.begin_close();
        let core = Arc::clone(self);
        spawn_detached(async move {
            tokio::select! {
                _ = core.closed.cancelled() => {}
                _ = sleep(core.limits.heartbeat_timeout) => {
                    tracing::debug!(connection = %core.id, "graceful close timed out");
                    core.terminate();
                }
            }
        });
    }

    /// Immediate close without flushing.
    pub(crate) fn abort(&self, reason: CloseReason) {
        self.record_close(reason, false);
        self.terminate();
    }

    pub(crate) fn is_open(&self) -> bool {
        !self.closed.is_cancelled() && !self.mux.is_closing()
    }

    pub(crate) async fn closed(&self) {
        self.closed.cancelled().await;
    }

    pub(crate) fn close_info(&self) -> Option<CloseInfo> {
        *self.close_info.lock()
    }

    pub(crate) fn rtt(&self) -> watch::Receiver<Option<Duration>> {
        self.rtt.subscribe()
    }

    pub(crate) fn limits(&self) -> &ConnectionLimits {
        &self.limits
    }

    fn record_close(&self, reason: CloseReason, by_peer: bool) {
        let mut info = self.close_info.lock();
        if info.is_none() {
            *info = Some(CloseInfo { reason, by_peer });
        }
    }

    fn terminate(&self) {
        self.closed.cancel();
        self.mux.shutdown();
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn touch_rx(&self) {
        self.last_rx_ms.store(self.now_ms(), Ordering::Relaxed);
        self.rx_count.fetch_add(1, Ordering::Relaxed);
    }

    fn rx_count(&self) -> u64 {
        self.rx_count.load(Ordering::Relaxed)
    }
}

async fn writer<S>(core: Arc<Core>, mut sink: S, mut tx: TxCipher)
where
    S: futures_util::Sink<LinkMessage, Error = TransportError> + Unpin,
{
    loop {
        if let Some(chunk) = core.mux.next_chunk() {
            let sealed = match tx.seal(&chunk) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(connection = %core.id, error = %e, "encrypt failed");
                    break;
                }
            };
            let sent = tokio::select! {
                res = sink.send(LinkMessage::Binary(sealed)) => res,
                _ = core.closed.cancelled() => break,
            };
            if sent.is_err() {
                break;
            }
            continue;
        }
        if core.mux.is_closing() && core.mux.is_drained() {
            let reason = core.close_info().map_or(CloseReason::Normal, |i| i.reason);
            let header = ChunkHeader::new(ChunkKind::Close, Priority::RealTime, 0, true);
            // A peer that stops reading must not keep the socket alive: the graceful
            // close timer cancels `closed`.
            let finish = async {
                match tx.seal(&encode_chunk(&header, &[reason as u8])) {
                    Ok(sealed) => {
                        if let Err(e) = sink.send(LinkMessage::Binary(sealed)).await {
                            tracing::debug!(error = %e, "failed to send close");
                        }
                    }
                    Err(e) => tracing::debug!(error = %e, "failed to seal close"),
                }
                if let Err(e) = sink.close().await {
                    tracing::debug!(error = %e, "failed to close the link");
                }
            };
            tokio::select! {
                _ = finish => {}
                _ = core.closed.cancelled() => {}
            }
            break;
        }
        tokio::select! {
            _ = core.mux.writer_notified() => {}
            _ = core.closed.cancelled() => break,
        }
    }
    tracing::trace!(connection = %core.id, "writer finished");
    core.terminate();
}

async fn reader<S>(core: Arc<Core>, mut stream: S, mut rx: RxCipher, inbound: mpsc::Sender<Inbound>)
where
    S: futures_util::Stream<Item = Result<LinkMessage, TransportError>> + Unpin,
{
    let mut reassembler = Reassembler::new(
        core.limits.max_message_size,
        core.limits.max_partial_messages,
    );
    loop {
        let msg = tokio::select! {
            msg = stream.next() => msg,
            _ = core.closed.cancelled() => break,
        };
        let data = match msg {
            Some(Ok(LinkMessage::Binary(data))) => data,
            Some(Ok(LinkMessage::Text(_))) => {
                tracing::warn!(connection = %core.id, "unexpected text message");
                core.abort(CloseReason::ProtocolError);
                break;
            }
            Some(Err(e)) => {
                tracing::debug!(connection = %core.id, error = %e, "link error");
                break;
            }
            None => break,
        };
        core.touch_rx();
        match handle_chunk(&core, &mut rx, &mut reassembler, &data) {
            Ok(Some(item)) => {
                let delivered = tokio::select! {
                    res = inbound.send(item) => res.is_ok(),
                    _ = core.closed.cancelled() => false,
                };
                if !delivered {
                    break;
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(connection = %core.id, error = %e, "closing connection");
                core.abort(CloseReason::ProtocolError);
                break;
            }
        }
        if core.closed.is_cancelled() {
            break;
        }
    }
    tracing::trace!(connection = %core.id, "reader finished");
    core.terminate();
}

fn handle_chunk(
    core: &Core,
    rx: &mut RxCipher,
    reassembler: &mut Reassembler,
    data: &[u8],
) -> Result<Option<Inbound>, TransportError> {
    let plain = rx.open(data)?;
    let (header, payload) = ChunkHeader::parse(&plain)?;
    match header.kind {
        ChunkKind::Ping => {
            core.send_control(ChunkKind::Pong, 0, payload)?;
            Ok(None)
        }
        ChunkKind::Pong => {
            if let Some(ts) = payload.first_chunk::<8>() {
                let sent = u64::from_le_bytes(*ts);
                let rtt = Duration::from_millis(core.now_ms().saturating_sub(sent));
                core.rtt.send_replace(Some(rtt));
            }
            Ok(None)
        }
        ChunkKind::Close => {
            let reason = CloseReason::from_u8(payload.first().copied().unwrap_or(0));
            tracing::debug!(connection = %core.id, ?reason, "peer closed connection");
            core.record_close(reason, true);
            core.terminate();
            Ok(None)
        }
        ChunkKind::Auth => Err(TransportError::Protocol(
            "auth chunk after authentication".into(),
        )),
        ChunkKind::WindowUpdate => {
            let len = payload
                .first_chunk::<4>()
                .map(|b| u32::from_le_bytes(*b))
                .ok_or_else(|| TransportError::Protocol("short window update".into()))?;
            core.mux.release(len)?;
            Ok(None)
        }
        _ => Ok({
            if !header.kind.is_control() && header.priority.is_flow_controlled() {
                // Acknowledge on receipt: the window bounds bytes in transit, while a slow
                // consumer is handled by the bounded inbound channel.
                core.mux.record_received(payload.len());
            }
            match reassembler.feed(header, payload)? {
                Some(Assembled::Message {
                    kind,
                    #[cfg(feature = "server")]
                    priority,
                    id,
                    payload,
                    ..
                }) => Some(Inbound::Message {
                    kind,
                    #[cfg(feature = "server")]
                    priority,
                    id,
                    payload,
                }),
                Some(Assembled::TooLarge { kind, id, .. }) => Some(Inbound::TooLarge { kind, id }),
                None => None,
            }
        }),
    }
}

async fn heartbeat(core: Arc<Core>) {
    let interval = core.limits.heartbeat_interval;
    let timeout = core.limits.heartbeat_timeout;
    loop {
        let seen = core.rx_count();
        let last_ms = core.last_rx_ms.load(Ordering::Relaxed);
        let deadline = core.start + Duration::from_millis(last_ms) + interval;
        tokio::select! {
            _ = sleep_until(deadline) => {}
            _ = core.closed.cancelled() => return,
        }
        if core.rx_count() != seen {
            continue;
        }
        if core
            .send_control(ChunkKind::Ping, 0, &core.now_ms().to_le_bytes())
            .is_err()
        {
            return;
        }
        tokio::select! {
            _ = sleep(timeout) => {}
            _ = core.closed.cancelled() => return,
        }
        if core.rx_count() == seen {
            tracing::debug!(connection = %core.id, "heartbeat timeout");
            core.abort(CloseReason::Timeout);
            return;
        }
    }
}
