use crate::error::TransportError;
use serde::{Deserialize, Serialize};

/// Size of the fixed chunk header in bytes.
pub const HEADER_LEN: usize = 8;

/// `flags` bit 0: last chunk of a logical message.
pub const FLAG_FIN: u8 = 0b0000_0001;

/// Kind of a chunk (and of the logical message it belongs to).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ChunkKind {
    /// Client → server request, `id > 0`.
    Request = 1,
    /// Server → client single response, same `id` as the request.
    Response = 2,
    /// Server → client element of a streamed response.
    StreamItem = 3,
    /// Server → client end of a streamed response (empty payload or error payload).
    StreamEnd = 4,
    /// Server → client uncorrelated event, `id = 0`.
    Event = 5,
    /// Client → server uncorrelated event, `id = 0`.
    ClientEvent = 6,
    /// Client → server: cancel request / stream `id`.
    Cancel = 7,
    /// Server → client: transport-level failure while processing request `id`.
    Error = 8,
    /// Heartbeat request; payload is a u64 LE timestamp.
    Ping = 9,
    /// Heartbeat reply; echoes the ping payload.
    Pong = 10,
    /// Authentication phase message.
    Auth = 11,
    /// Polite close with a reason code.
    Close = 12,
    /// Flow control credit: u32 LE count of `Stream` / `Bulk` payload bytes received.
    WindowUpdate = 13,
}

impl ChunkKind {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::Request,
            2 => Self::Response,
            3 => Self::StreamItem,
            4 => Self::StreamEnd,
            5 => Self::Event,
            6 => Self::ClientEvent,
            7 => Self::Cancel,
            8 => Self::Error,
            9 => Self::Ping,
            10 => Self::Pong,
            11 => Self::Auth,
            12 => Self::Close,
            13 => Self::WindowUpdate,
            _ => return None,
        })
    }

    /// Control chunks bypass WFQ and are always single-chunk messages.
    pub fn is_control(self) -> bool {
        matches!(
            self,
            Self::Ping | Self::Pong | Self::Cancel | Self::Close | Self::Auth | Self::WindowUpdate
        )
    }
}

/// Priority level of a logical message.
///
/// WFQ weights (chunks per round): RealTime 8, Normal 4, Stream 2, Bulk 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum Priority {
    /// Latency-sensitive data (audio, urgent control).
    RealTime = 0,
    /// Requests, responses and events.
    Normal = 1,
    /// Streamed responses.
    Stream = 2,
    /// File transfers and other background data.
    Bulk = 3,
}

impl Priority {
    pub const COUNT: usize = 4;
    pub const ALL: [Priority; Priority::COUNT] =
        [Self::RealTime, Self::Normal, Self::Stream, Self::Bulk];

    pub fn from_u8(value: u8) -> Option<Self> {
        Self::ALL.get(usize::from(value)).copied()
    }

    pub fn index(self) -> usize {
        self as usize
    }

    /// `Stream` and `Bulk` data is limited by the flow control window.
    pub fn is_flow_controlled(self) -> bool {
        matches!(self, Self::Stream | Self::Bulk)
    }

    /// WFQ weight of this level.
    pub fn weight(self) -> usize {
        match self {
            Self::RealTime => 8,
            Self::Normal => 4,
            Self::Stream => 2,
            Self::Bulk => 1,
        }
    }
}

/// Fixed little-endian chunk header.
///
/// ```text
/// offset size field
/// 0      1    kind
/// 1      1    flags     bit0 = FIN
/// 2      1    priority
/// 3      1    reserved  = 0
/// 4      4    id        u32 LE
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkHeader {
    pub kind: ChunkKind,
    pub fin: bool,
    pub priority: Priority,
    pub id: u32,
}

impl ChunkHeader {
    pub fn new(kind: ChunkKind, priority: Priority, id: u32, fin: bool) -> Self {
        Self {
            kind,
            fin,
            priority,
            id,
        }
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let id = self.id.to_le_bytes();
        let flags = if self.fin { FLAG_FIN } else { 0 };
        [
            self.kind as u8,
            flags,
            self.priority as u8,
            0,
            id[0],
            id[1],
            id[2],
            id[3],
        ]
    }

    /// Parse a header and return it together with the remaining payload.
    pub fn parse(chunk: &[u8]) -> Result<(Self, &[u8]), TransportError> {
        let (head, payload) = chunk
            .split_first_chunk::<HEADER_LEN>()
            .ok_or_else(|| TransportError::Protocol("chunk shorter than header".into()))?;
        let kind = ChunkKind::from_u8(head[0])
            .ok_or_else(|| TransportError::Protocol(format!("unknown chunk kind {}", head[0])))?;
        let priority = Priority::from_u8(head[2])
            .ok_or_else(|| TransportError::Protocol(format!("unknown priority {}", head[2])))?;
        let id = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        Ok((
            Self {
                kind,
                fin: head[1] & FLAG_FIN != 0,
                priority,
                id,
            },
            payload,
        ))
    }
}

/// Build a plaintext chunk (header + payload).
pub fn encode_chunk(header: &ChunkHeader, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&header.to_bytes());
    out.extend_from_slice(payload);
    out
}

/// Number of chunks needed for a payload of `len` bytes (at least one).
pub fn chunk_count(len: usize, chunk_size: usize) -> usize {
    if len == 0 || chunk_size == 0 {
        1
    } else {
        len.div_ceil(chunk_size)
    }
}

/// Split a logical message into plaintext chunks of at most `chunk_size` payload bytes.
pub fn split_message(
    kind: ChunkKind,
    priority: Priority,
    id: u32,
    payload: &[u8],
    chunk_size: usize,
) -> Vec<Vec<u8>> {
    if payload.is_empty() || chunk_size == 0 {
        return vec![encode_chunk(
            &ChunkHeader::new(kind, priority, id, true),
            payload,
        )];
    }
    let count = chunk_count(payload.len(), chunk_size);
    payload
        .chunks(chunk_size)
        .enumerate()
        .map(|(i, part)| encode_chunk(&ChunkHeader::new(kind, priority, id, i + 1 == count), part))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() -> Result<(), TransportError> {
        let header = ChunkHeader::new(ChunkKind::StreamItem, Priority::Bulk, 0xDEAD_BEEF, true);
        let chunk = encode_chunk(&header, b"abc");
        assert_eq!(&chunk[..HEADER_LEN], &[3, 1, 3, 0, 0xEF, 0xBE, 0xAD, 0xDE]);
        let (parsed, payload) = ChunkHeader::parse(&chunk)?;
        assert_eq!(parsed, header);
        assert_eq!(payload, b"abc");
        Ok(())
    }

    #[test]
    fn every_kind_round_trips() -> Result<(), TransportError> {
        for raw in 1..=13u8 {
            let kind = ChunkKind::from_u8(raw)
                .ok_or_else(|| TransportError::Protocol("missing kind".into()))?;
            let chunk = encode_chunk(&ChunkHeader::new(kind, Priority::Normal, 7, false), &[]);
            let (parsed, payload) = ChunkHeader::parse(&chunk)?;
            assert_eq!(parsed.kind, kind);
            assert!(!parsed.fin);
            assert!(payload.is_empty());
        }
        Ok(())
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(ChunkHeader::parse(&[1, 0, 0]).is_err());
        assert!(ChunkHeader::parse(&[0, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(ChunkHeader::parse(&[14, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(ChunkHeader::parse(&[1, 0, 4, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn split_sets_fin_only_on_last() -> Result<(), TransportError> {
        let payload = vec![7u8; 10];
        let chunks = split_message(ChunkKind::Request, Priority::Normal, 5, &payload, 4);
        assert_eq!(chunks.len(), 3);
        let mut joined = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let (header, part) = ChunkHeader::parse(chunk)?;
            assert_eq!(header.fin, i == 2);
            assert_eq!(header.id, 5);
            joined.extend_from_slice(part);
        }
        assert_eq!(joined, payload);
        Ok(())
    }

    #[test]
    fn empty_message_is_single_fin_chunk() -> Result<(), TransportError> {
        let chunks = split_message(ChunkKind::StreamEnd, Priority::Normal, 9, &[], 4);
        assert_eq!(chunks.len(), 1);
        let (header, payload) = ChunkHeader::parse(&chunks[0])?;
        assert!(header.fin);
        assert!(payload.is_empty());
        Ok(())
    }
}
