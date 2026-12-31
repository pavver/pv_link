//! Connections the [`Hub`](super::Hub) dials itself: the TCP connect and WebSocket upgrade run on
//! the caller's thread, the setup and session on the hub thread, and [`DialedLink::run`] pumps
//! the peer's frames into the hub on the caller's thread, which needs no room for Noise.

use super::pushed::{FrameFeeder, FrameSink};
use super::ws::{WsRead, WsStream};
use crate::connection::ConnectionId;
use crate::error::TransportError;
use parking_lot::Mutex;
use pv_link_core::link::LinkMessage;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::Duration;

/// How long the reader waits before offering a frame again to a full hub queue.
const FULL_QUEUE_RETRY: Duration = Duration::from_millis(10);

/// One handle of a dialed TCP stream, shared rather than duplicated (a socket descriptor is
/// scarce on a device). The reader (answering pings) and the hub's sink both write to it; a
/// shared lock keeps each `write` call, one WebSocket frame, whole.
#[derive(Clone)]
pub(super) struct SharedTcp {
    tcp: Arc<TcpStream>,
    write: Arc<Mutex<()>>,
}

impl SharedTcp {
    fn shutdown(&self) {
        shutdown(&self.tcp);
    }
}

fn shutdown(tcp: &TcpStream) {
    if let Err(e) = tcp.shutdown(Shutdown::Both) {
        tracing::debug!(error = %e, "dialed tcp shutdown");
    }
}

impl Read for SharedTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.tcp).read(buf)
    }
}

impl Write for SharedTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _turn = self.write.lock();
        (&*self.tcp).write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self.tcp).flush()
    }
}

/// Split an upgraded WebSocket into the reader kept by [`DialedLink`] and the hub's sink.
pub(super) fn split(ws: WsStream<TcpStream>) -> (WsStream<SharedTcp>, DialSink) {
    let (tcp, buf) = ws.into_parts();
    let shared = SharedTcp {
        tcp: Arc::new(tcp),
        write: Arc::new(Mutex::new(())),
    };
    let writer = WsStream::from_parts(shared.clone(), Vec::new());
    (
        WsStream::from_parts(shared, buf),
        DialSink {
            ws: Mutex::new(writer),
        },
    )
}

/// The hub's way out to a peer it dialed.
pub(super) struct DialSink {
    ws: Mutex<WsStream<SharedTcp>>,
}

impl FrameSink for DialSink {
    fn send_binary(&self, bytes: &[u8]) -> io::Result<()> {
        self.ws.lock().send_binary(bytes).map_err(io::Error::other)
    }

    fn send_text(&self, text: &str) -> io::Result<()> {
        self.ws.lock().send_text(text).map_err(io::Error::other)
    }

    fn close(&self) {
        let mut ws = self.ws.lock();
        if let Err(e) = ws.send_close() {
            tracing::debug!(error = %e, "failed to send ws close");
        }
        ws.get_ref().shutdown();
    }
}

/// A connection the hub dialed: call [`run`](Self::run) on a thread of your own to carry the
/// peer's frames to the hub, which runs the setup and the session.
pub struct DialedLink {
    ws: WsStream<SharedTcp>,
    feeder: FrameFeeder,
}

impl std::fmt::Debug for DialedLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialedLink").finish_non_exhaustive()
    }
}

impl DialedLink {
    pub(super) fn new(ws: WsStream<SharedTcp>, feeder: FrameFeeder) -> Self {
        Self { ws, feeder }
    }

    /// The hub's id of this connection, as its [`HubHandler`](super::HubHandler) sees it.
    pub fn connection_id(&self) -> ConnectionId {
        self.feeder.connection_id()
    }

    /// A handle that ends this link from any thread, for when the application no longer wants
    /// it (say, its server changed).
    pub fn closer(&self) -> LinkCloser {
        LinkCloser {
            tcp: Arc::clone(&self.ws.get_ref().tcp),
        }
    }

    /// Carry the peer's frames to the hub until the link ends, and return why it ended:
    /// [`TransportError::ConnectionLost`] when the peer or the hub closed it.
    pub fn run(mut self) -> TransportError {
        let cause = loop {
            match self.ws.read_step() {
                Ok(WsRead::Message(msg)) => {
                    if let Err(e) = self.feed(msg) {
                        break e;
                    }
                }
                Ok(WsRead::Timeout) => {}
                Ok(WsRead::Closed) => break TransportError::ConnectionLost,
                Err(e) => break e,
            }
        };
        self.feeder.disconnected();
        self.ws.get_ref().shutdown();
        cause
    }

    /// Queue `msg` for the hub, waiting while its queue for this connection is full.
    fn feed(&self, mut msg: LinkMessage) -> Result<(), TransportError> {
        while let Some(back) = self.feeder.offer(msg)? {
            msg = back;
            std::thread::sleep(FULL_QUEUE_RETRY);
        }
        Ok(())
    }
}

/// Ends a [`DialedLink`] from any thread: [`DialedLink::run`] returns, and the hub closes the
/// connection as one whose peer went away.
#[derive(Clone)]
pub struct LinkCloser {
    tcp: Arc<TcpStream>,
}

impl std::fmt::Debug for LinkCloser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkCloser").finish_non_exhaustive()
    }
}

impl LinkCloser {
    pub fn close(&self) {
        shutdown(&self.tcp);
    }
}
