//! Minimal RFC 6455 WebSocket client over `std::io::{Read, Write}` and `std::net::TcpStream`.
//!
//! Only plain `ws://` is supported: `pv_link` encrypts and authenticates the channel with Noise XX.
//! `Sec-WebSocket-Accept` is intentionally not verified here because checking it requires SHA-1;
//! Noise XX authenticates the peer, and the accept header only guards against HTTP caching proxies.

use super::url::WsUrl;
use crate::error::TransportError;
use crate::frame::MAX_LINK_MESSAGE;
use pv_link_core::link::LinkMessage;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::time::Duration;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

const MAX_HTTP_HEADER: usize = 8192;
const MAX_CONTROL_PAYLOAD: usize = 125;

/// Outcome of one blocking WebSocket read step.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WsRead {
    Message(LinkMessage),
    Timeout,
    Closed,
}

/// Blocking WebSocket client over any `Read + Write` stream.
pub(crate) struct WsStream<S> {
    stream: S,
    buf: Vec<u8>,
    frag: Option<(u8, Vec<u8>)>,
}

impl WsStream<TcpStream> {
    /// Dial `url` over TCP and complete the HTTP/1.1 WebSocket upgrade within `connect_timeout`.
    pub(crate) fn connect_tcp(
        url: &WsUrl,
        connect_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let tcp = dial_addrs(url, connect_timeout)?;
        configure_tcp(&tcp, io_timeout)?;
        Self::connect_stream(tcp, url)
    }

    /// Wait up to `timeout` for the next message; returns `Ok(None)` on timeout.
    pub(super) fn recv(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<LinkMessage>, TransportError> {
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

    /// Close the WebSocket and shut down the underlying TCP socket; best-effort.
    pub(super) fn close(&mut self) {
        if let Err(e) = self.send_close() {
            tracing::debug!(error = %e, "failed to send ws close");
        }
        self.shutdown();
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> Result<(), TransportError> {
        self.stream
            .set_read_timeout(timeout)
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))
    }

    fn shutdown(&self) {
        if let Err(e) = self.stream.shutdown(Shutdown::Both) {
            tracing::debug!(error = %e, "tcp shutdown");
        }
    }
}

fn dial_addrs(url: &WsUrl, connect_timeout: Duration) -> Result<TcpStream, TransportError> {
    let addrs = url
        .socket_addr()
        .to_socket_addrs()
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last_err = Some(e),
        }
    }
    let msg = last_err.map_or_else(|| "no addresses resolved".into(), |e| e.to_string());
    Err(TransportError::ConnectionFailed(msg))
}

fn configure_tcp(tcp: &TcpStream, io_timeout: Duration) -> Result<(), TransportError> {
    if let Err(e) = tcp.set_nodelay(true) {
        tracing::debug!(error = %e, "failed to set TCP_NODELAY");
    }
    tcp.set_read_timeout(Some(io_timeout))
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;
    tcp.set_write_timeout(Some(io_timeout))
        .map_err(|e| TransportError::ConnectionFailed(e.to_string()))
}

impl<S: Read + Write> WsStream<S> {
    /// Perform the HTTP/1.1 upgrade handshake on an already-connected stream.
    ///
    /// `Sec-WebSocket-Accept` is intentionally not verified (would require SHA-1): Noise XX
    /// authenticates the peer, and the accept header only guards HTTP caches.
    pub(crate) fn connect_stream(mut stream: S, url: &WsUrl) -> Result<Self, TransportError> {
        let key_bytes: [u8; 16] = random_bytes()?;
        let key = encode_base64(&key_bytes);
        let req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n",
            url.path,
            url.host_header(),
            key
        );
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| TransportError::ConnectionFailed(e.to_string()))?;

        let mut buf = Vec::with_capacity(256);
        let header_end = read_http_headers(&mut stream, &mut buf)?;
        let header_text = std::str::from_utf8(&buf[..header_end])
            .map_err(|_| TransportError::ConnectionFailed("non-UTF-8 upgrade response".into()))?;
        let status_line = header_text.lines().next().unwrap_or("");
        if !status_line.starts_with("HTTP/1.1 101") {
            return Err(TransportError::ConnectionFailed(format!(
                "websocket upgrade failed: {status_line}"
            )));
        }
        buf.drain(..header_end + 4);
        Ok(Self {
            stream,
            buf,
            frag: None,
        })
    }

    /// Take the upgraded stream apart: the stream and the bytes read past the upgrade.
    pub(crate) fn into_parts(self) -> (S, Vec<u8>) {
        (self.stream, self.buf)
    }

    /// Rebuild an upgraded stream from [`into_parts`](Self::into_parts) (or a clone of its stream).
    pub(crate) fn from_parts(stream: S, buf: Vec<u8>) -> Self {
        Self {
            stream,
            buf,
            frag: None,
        }
    }

    pub(crate) fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Construct a stream directly in framed mode (for unit tests without HTTP upgrade).
    #[cfg(test)]
    fn from_raw(stream: S) -> Self {
        Self::from_parts(stream, Vec::new())
    }

    pub(crate) fn send_message(&mut self, msg: &LinkMessage) -> Result<(), TransportError> {
        match msg {
            LinkMessage::Text(text) => self.send_frame(OP_TEXT, text.as_bytes()),
            LinkMessage::Binary(bytes) => self.send_frame(OP_BINARY, bytes),
        }
    }

    pub(crate) fn send_binary(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        self.send_frame(OP_BINARY, bytes)
    }

    pub(crate) fn send_text(&mut self, text: &str) -> Result<(), TransportError> {
        self.send_frame(OP_TEXT, text.as_bytes())
    }

    pub(crate) fn send_close(&mut self) -> Result<(), TransportError> {
        self.send_frame(OP_CLOSE, &[])
    }

    pub(crate) fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), TransportError> {
        let mask: [u8; 4] = random_bytes()?;
        // One write per frame: a stream shared by two writers (see `dial`) keeps frames whole.
        let mut frame = encode_client_header(opcode, payload.len(), mask);
        let start = frame.len();
        frame.extend_from_slice(payload);
        apply_mask(&mut frame[start..], mask);
        self.stream
            .write_all(&frame)
            .and_then(|()| self.stream.flush())
            .map_err(|_| TransportError::ConnectionLost)
    }

    /// Read until a full data message arrives, the peer closes, or the read times out.
    pub(crate) fn read_step(&mut self) -> Result<WsRead, TransportError> {
        loop {
            let frame = match self.read_frame()? {
                FrameRead::Frame(frame) => frame,
                FrameRead::Timeout => return Ok(WsRead::Timeout),
                FrameRead::Eof => return Ok(WsRead::Closed),
            };
            if let Some(done) = self.dispatch_frame(frame)? {
                return Ok(done);
            }
        }
    }

    fn dispatch_frame(&mut self, frame: Frame) -> Result<Option<WsRead>, TransportError> {
        if frame.opcode >= 0x8 {
            self.handle_control_frame(frame)
        } else {
            Ok(self.assemble_data(frame)?.map(WsRead::Message))
        }
    }

    fn handle_control_frame(&mut self, frame: Frame) -> Result<Option<WsRead>, TransportError> {
        if !frame.fin || frame.payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(TransportError::Protocol(
                "invalid websocket control frame".into(),
            ));
        }
        match frame.opcode {
            OP_PING => {
                self.send_frame(OP_PONG, &frame.payload)?;
                Ok(None)
            }
            OP_PONG => Ok(None),
            OP_CLOSE => {
                if let Err(e) = self.send_frame(OP_CLOSE, &[]) {
                    tracing::debug!(error = %e, "failed to echo ws close");
                }
                Ok(Some(WsRead::Closed))
            }
            other => Err(TransportError::Protocol(format!(
                "unknown websocket control opcode {other}"
            ))),
        }
    }

    fn assemble_data(&mut self, frame: Frame) -> Result<Option<LinkMessage>, TransportError> {
        match frame.opcode {
            OP_TEXT | OP_BINARY => self.start_data_frame(frame),
            OP_CONT => self.continue_data_frame(frame),
            other => Err(TransportError::Protocol(format!(
                "unknown websocket opcode {other}"
            ))),
        }
    }

    fn start_data_frame(&mut self, frame: Frame) -> Result<Option<LinkMessage>, TransportError> {
        if self.frag.is_some() {
            return Err(TransportError::Protocol(
                "new data frame while fragmented message is open".into(),
            ));
        }
        if frame.fin {
            return decode_link_message(frame.opcode, frame.payload).map(Some);
        }
        self.frag = Some((frame.opcode, frame.payload));
        Ok(None)
    }

    fn continue_data_frame(&mut self, frame: Frame) -> Result<Option<LinkMessage>, TransportError> {
        let Some((orig_op, mut acc)) = self.frag.take() else {
            return Err(TransportError::Protocol(
                "unexpected websocket continuation frame".into(),
            ));
        };
        if acc.len().saturating_add(frame.payload.len()) > MAX_LINK_MESSAGE {
            return Err(TransportError::MessageTooLarge {
                max: MAX_LINK_MESSAGE,
            });
        }
        acc.extend_from_slice(&frame.payload);
        if frame.fin {
            return decode_link_message(orig_op, acc).map(Some);
        }
        self.frag = Some((orig_op, acc));
        Ok(None)
    }

    fn read_frame(&mut self) -> Result<FrameRead, TransportError> {
        if let Some(stop) = self.fill_or_stop(2)? {
            return Ok(stop);
        }
        let prefix = parse_frame_prefix(self.buf[0], self.buf[1])?;
        let header_len = prefix.header_len();
        if let Some(stop) = self.fill_or_stop(header_len)? {
            return Ok(stop);
        }
        let payload_len = decode_payload_len(prefix.len7, &self.buf)?;
        self.finish_frame(prefix, header_len, payload_len)
    }

    fn fill_or_stop(&mut self, needed: usize) -> Result<Option<FrameRead>, TransportError> {
        match self.fill_to(needed)? {
            Fill::Ready => Ok(None),
            Fill::Timeout => Ok(Some(FrameRead::Timeout)),
            Fill::Eof => Ok(Some(FrameRead::Eof)),
        }
    }

    fn finish_frame(
        &mut self,
        prefix: FramePrefix,
        header_len: usize,
        payload_len: usize,
    ) -> Result<FrameRead, TransportError> {
        let total = header_len + payload_len;
        if let Some(stop) = self.fill_or_stop(total)? {
            return Ok(stop);
        }
        let mask = prefix.masked.then(|| mask_at(&self.buf, header_len - 4));
        let mut payload = self.buf[header_len..total].to_vec();
        self.buf.drain(..total);
        if let Some(mask) = mask {
            apply_mask(&mut payload, mask);
        }
        Ok(FrameRead::Frame(Frame {
            fin: prefix.fin,
            opcode: prefix.opcode,
            payload,
        }))
    }

    fn fill_to(&mut self, needed: usize) -> Result<Fill, TransportError> {
        let mut tmp = [0u8; 1024];
        while self.buf.len() < needed {
            let want = (needed - self.buf.len()).min(tmp.len());
            match self.stream.read(&mut tmp[..want]) {
                Ok(0) => return Ok(Fill::Eof),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Ok(Fill::Timeout);
                }
                Err(_) => return Err(TransportError::ConnectionLost),
            }
        }
        Ok(Fill::Ready)
    }
}

struct Frame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

struct FramePrefix {
    fin: bool,
    opcode: u8,
    masked: bool,
    len7: u8,
}

impl FramePrefix {
    fn header_len(&self) -> usize {
        let ext = match self.len7 {
            0..=125 => 0,
            126 => 2,
            _ => 8,
        };
        let mask = if self.masked { 4 } else { 0 };
        2 + ext + mask
    }
}

enum FrameRead {
    Frame(Frame),
    Timeout,
    Eof,
}

enum Fill {
    Ready,
    Timeout,
    Eof,
}

fn parse_frame_prefix(b0: u8, b1: u8) -> Result<FramePrefix, TransportError> {
    if (b0 & 0x70) != 0 {
        return Err(TransportError::Protocol(
            "websocket reserved bits must be zero".into(),
        ));
    }
    Ok(FramePrefix {
        fin: (b0 & 0x80) != 0,
        opcode: b0 & 0x0f,
        masked: (b1 & 0x80) != 0,
        len7: b1 & 0x7f,
    })
}

fn decode_payload_len(len7: u8, buf: &[u8]) -> Result<usize, TransportError> {
    let payload_len: u64 = match len7 {
        0..=125 => u64::from(len7),
        126 => u64::from(u16::from_be_bytes([buf[2], buf[3]])),
        _ => u64::from_be_bytes([
            buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
        ]),
    };
    if payload_len > MAX_LINK_MESSAGE as u64 {
        return Err(TransportError::MessageTooLarge {
            max: MAX_LINK_MESSAGE,
        });
    }
    Ok(payload_len as usize)
}

fn mask_at(buf: &[u8], offset: usize) -> [u8; 4] {
    [
        buf[offset],
        buf[offset + 1],
        buf[offset + 2],
        buf[offset + 3],
    ]
}

fn apply_mask(bytes: &mut [u8], mask: [u8; 4]) {
    for (i, b) in bytes.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

fn encode_client_header(opcode: u8, len: usize, mask: [u8; 4]) -> Vec<u8> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0f));
    if len <= 125 {
        header.push(0x80 | (len as u8));
    } else if len <= 65535 {
        header.push(0x80 | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    header.extend_from_slice(&mask);
    header
}

fn decode_link_message(opcode: u8, payload: Vec<u8>) -> Result<LinkMessage, TransportError> {
    match opcode {
        OP_TEXT => {
            let text = String::from_utf8(payload)
                .map_err(|_| TransportError::Protocol("invalid UTF-8 in text frame".into()))?;
            Ok(LinkMessage::Text(text))
        }
        OP_BINARY => Ok(LinkMessage::Binary(payload)),
        other => Err(TransportError::Protocol(format!(
            "unexpected data opcode {other}"
        ))),
    }
}

fn read_http_headers<R: Read>(stream: &mut R, buf: &mut Vec<u8>) -> Result<usize, TransportError> {
    loop {
        if buf.len() >= MAX_HTTP_HEADER {
            return Err(TransportError::ConnectionFailed(
                "upgrade response headers too large".into(),
            ));
        }
        buf.push(read_one_byte(stream)?);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            return Ok(buf.len() - 4);
        }
    }
}

fn read_one_byte<R: Read>(stream: &mut R) -> Result<u8, TransportError> {
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                return Err(TransportError::ConnectionFailed(
                    "unexpected EOF in upgrade".into(),
                ));
            }
            Ok(_) => return Ok(byte[0]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(TransportError::ConnectionFailed(e.to_string())),
        }
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], TransportError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf)
        .map_err(|e| TransportError::ConnectionFailed(format!("randomness failed: {e}")))?;
    Ok(buf)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::url::parse_ws_url;
    use std::collections::VecDeque;

    /// In-memory `Read + Write` pair with configurable max bytes per read (for partial read tests).
    struct MemStream {
        rx: VecDeque<u8>,
        tx: Vec<u8>,
        max_chunk: usize,
        timeout_on_empty: bool,
    }

    impl MemStream {
        fn new(rx: Vec<u8>) -> Self {
            Self {
                rx: rx.into(),
                tx: Vec::new(),
                max_chunk: usize::MAX,
                timeout_on_empty: false,
            }
        }

        fn one_byte_at_a_time(rx: Vec<u8>) -> Self {
            Self {
                rx: rx.into(),
                tx: Vec::new(),
                max_chunk: 1,
                timeout_on_empty: false,
            }
        }
    }

    impl Read for MemStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.rx.is_empty() {
                if self.timeout_on_empty {
                    return Err(std::io::Error::new(ErrorKind::WouldBlock, "timeout"));
                }
                return Ok(0);
            }
            let n = buf.len().min(self.rx.len()).min(self.max_chunk);
            for slot in buf.iter_mut().take(n) {
                *slot = self.rx.pop_front().expect("checked len");
            }
            Ok(n)
        }
    }

    impl Write for MemStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.tx.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Encode an unmasked server-to-client frame.
    fn server_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
        let len = payload.len();
        if len <= 125 {
            out.push(len as u8);
        } else if len <= 65535 {
            out.push(126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    /// Decode a masked client-to-server frame written to `tx`.
    fn decode_client_frame(raw: &[u8]) -> (bool, u8, [u8; 4], Vec<u8>) {
        assert!(raw.len() >= 6);
        let fin = (raw[0] & 0x80) != 0;
        let opcode = raw[0] & 0x0f;
        assert_ne!(raw[1] & 0x80, 0, "client frames must be masked");
        let len7 = raw[1] & 0x7f;
        let (len, offset) = match len7 {
            0..=125 => (usize::from(len7), 2),
            126 => (usize::from(u16::from_be_bytes([raw[2], raw[3]])), 4),
            _ => (
                u64::from_be_bytes([
                    raw[2], raw[3], raw[4], raw[5], raw[6], raw[7], raw[8], raw[9],
                ]) as usize,
                10,
            ),
        };
        let mask = mask_at(raw, offset);
        let mut payload = raw[offset + 4..offset + 4 + len].to_vec();
        apply_mask(&mut payload, mask);
        (fin, opcode, mask, payload)
    }

    #[test]
    fn http_upgrade_sends_key_and_requires_101() -> Result<(), TransportError> {
        let url = parse_ws_url("ws://127.0.0.1:8080/pv")?;
        let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec();
        let ws = WsStream::connect_stream(MemStream::new(response), &url)?;
        let sent = String::from_utf8(ws.stream.tx).expect("ASCII request");
        assert!(sent.starts_with("GET /pv HTTP/1.1\r\n"));
        assert!(sent.contains("Host: 127.0.0.1:8080\r\n"));
        assert!(sent.contains("Sec-WebSocket-Key: "));

        let rejected = b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec();
        assert!(matches!(
            WsStream::connect_stream(MemStream::new(rejected), &url),
            Err(TransportError::ConnectionFailed(_))
        ));
        Ok(())
    }

    #[test]
    fn http_upgrade_rejects_truncated_and_oversized_headers() -> Result<(), TransportError> {
        let url = parse_ws_url("ws://127.0.0.1:8080/pv")?;
        let truncated = b"HTTP/1.1 101 Switching Protocols\r\n".to_vec();
        assert!(matches!(
            WsStream::connect_stream(MemStream::new(truncated), &url),
            Err(TransportError::ConnectionFailed(_))
        ));

        let oversized = vec![b'X'; MAX_HTTP_HEADER + 16];
        assert!(matches!(
            WsStream::connect_stream(MemStream::new(oversized), &url),
            Err(TransportError::ConnectionFailed(_))
        ));
        Ok(())
    }

    #[test]
    fn client_frames_are_masked_and_round_trip_text_and_binary() -> Result<(), TransportError> {
        let mut ws = WsStream::from_raw(MemStream::new(Vec::new()));
        ws.send_message(&LinkMessage::Text("hello".into()))?;
        let (fin, op, _mask, payload) = decode_client_frame(&ws.stream.tx);
        assert!(fin);
        assert_eq!(op, OP_TEXT);
        assert_eq!(payload, b"hello");

        ws.stream.tx.clear();
        let medium = vec![0xAB; 300];
        ws.send_message(&LinkMessage::Binary(medium.clone()))?;
        let (fin, op, _mask, payload) = decode_client_frame(&ws.stream.tx);
        assert!(fin);
        assert_eq!(op, OP_BINARY);
        assert_eq!(payload, medium);
        Ok(())
    }

    #[test]
    fn fragmented_messages_are_reassembled_even_with_one_byte_reads() -> Result<(), TransportError>
    {
        let mut wire = Vec::new();
        wire.extend_from_slice(&server_frame(false, OP_BINARY, b"part1-"));
        wire.extend_from_slice(&server_frame(true, OP_PING, b"hb"));
        wire.extend_from_slice(&server_frame(true, OP_PONG, b""));
        wire.extend_from_slice(&server_frame(false, OP_CONT, b"part2-"));
        wire.extend_from_slice(&server_frame(true, OP_CONT, b"part3"));

        let mut ws = WsStream::from_raw(MemStream::one_byte_at_a_time(wire));
        let read = ws.read_step()?;
        assert_eq!(
            read,
            WsRead::Message(LinkMessage::Binary(b"part1-part2-part3".to_vec()))
        );
        // The interleaved Ping must have been answered with a masked Pong carrying "hb".
        let (fin, op, _mask, pong) = decode_client_frame(&ws.stream.tx);
        assert!(fin);
        assert_eq!(op, OP_PONG);
        assert_eq!(pong, b"hb");
        Ok(())
    }

    #[test]
    fn invalid_control_and_fragment_frames_return_protocol_errors() {
        // Fragmented control frame.
        let mut ws = WsStream::from_raw(MemStream::new(server_frame(false, OP_PING, b"x")));
        assert!(matches!(ws.read_step(), Err(TransportError::Protocol(_))));

        // Unknown control opcode.
        let mut ws = WsStream::from_raw(MemStream::new(server_frame(true, 0xB, b"")));
        assert!(matches!(ws.read_step(), Err(TransportError::Protocol(_))));

        // Unexpected continuation frame.
        let mut ws = WsStream::from_raw(MemStream::new(server_frame(true, OP_CONT, b"orphan")));
        assert!(matches!(ws.read_step(), Err(TransportError::Protocol(_))));

        // New data frame while fragmented message is open.
        let mut wire = server_frame(false, OP_BINARY, b"first");
        wire.extend_from_slice(&server_frame(true, OP_BINARY, b"nested"));
        let mut ws = WsStream::from_raw(MemStream::new(wire));
        assert!(matches!(ws.read_step(), Err(TransportError::Protocol(_))));

        // Non-zero reserved bits.
        let mut ws = WsStream::from_raw(MemStream::new(vec![0xC0 | OP_BINARY, 0x00]));
        assert!(matches!(ws.read_step(), Err(TransportError::Protocol(_))));
    }

    #[test]
    fn close_frame_echoes_close_and_reports_closed() -> Result<(), TransportError> {
        let wire = server_frame(true, OP_CLOSE, &[]);
        let mut ws = WsStream::from_raw(MemStream::new(wire));
        assert_eq!(ws.read_step()?, WsRead::Closed);
        let (fin, op, _mask, payload) = decode_client_frame(&ws.stream.tx);
        assert!(fin);
        assert_eq!(op, OP_CLOSE);
        assert!(payload.is_empty());
        Ok(())
    }

    #[test]
    fn oversized_single_frame_is_refused_before_reading_body() {
        let too_big = (MAX_LINK_MESSAGE as u64) + 1;
        let mut header = vec![0x80 | OP_BINARY, 127];
        header.extend_from_slice(&too_big.to_be_bytes());
        let mut ws = WsStream::from_raw(MemStream::new(header));
        assert_eq!(
            ws.read_step(),
            Err(TransportError::MessageTooLarge {
                max: MAX_LINK_MESSAGE
            })
        );
    }

    #[test]
    fn partial_frame_survives_read_timeout_and_resumes() -> Result<(), TransportError> {
        let full = server_frame(true, OP_TEXT, b"resumed");
        let (first_half, second_half) = full.split_at(3);
        let mut mem = MemStream::new(first_half.to_vec());
        mem.timeout_on_empty = true;
        let mut ws = WsStream::from_raw(mem);

        assert_eq!(ws.read_step()?, WsRead::Timeout);
        ws.stream.rx.extend(second_half);
        assert_eq!(
            ws.read_step()?,
            WsRead::Message(LinkMessage::Text("resumed".into()))
        );
        Ok(())
    }
}
