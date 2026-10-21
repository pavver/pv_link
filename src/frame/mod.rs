//! Chunk format, splitting of logical messages into chunks and reassembly.
//!
//! One WebSocket binary message = one Noise transport message = one chunk.

mod header;
mod reassembly;

pub use header::{
    ChunkHeader, ChunkKind, FLAG_FIN, HEADER_LEN, Priority, chunk_count, encode_chunk,
    split_message,
};
pub use reassembly::{Assembled, Reassembler};

/// Noise transport messages are limited to 65535 bytes including the 16-byte AEAD tag.
pub const MAX_CHUNK_SIZE: usize = 65535 - 16 - HEADER_LEN;

/// Largest WebSocket message the transport sends (one Noise transport message).
/// Servers should cap the WebSocket message and frame size at it, so a peer cannot
/// make them buffer large messages before authentication.
pub const MAX_LINK_MESSAGE: usize = 65535;

/// Default payload bytes per chunk.
pub const DEFAULT_CHUNK_SIZE: usize = 16 * 1024;

/// Default maximum size of one logical message.
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// Default flow control window for `Stream` / `Bulk` data.
pub const DEFAULT_FLOW_WINDOW: usize = 512 * 1024;

/// Default limit of simultaneously incomplete messages per connection.
pub const DEFAULT_MAX_PARTIAL_MESSAGES: usize = 64;

/// Error codes carried by `Error` chunks (single byte payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    /// The request exceeded `max_message_size` and was discarded.
    MessageTooLarge = 1,
    /// The peer refused the request for transport reasons (e.g. shutting down).
    Unavailable = 2,
}

impl ErrorCode {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::MessageTooLarge),
            2 => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Reason carried by a `Close` chunk (single byte payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CloseReason {
    /// Regular close (drained connection, client going away).
    Normal = 0,
    /// The same device opened a newer connection.
    Replaced = 1,
    /// The server is shutting down.
    Shutdown = 2,
    /// The peer violated the wire format or limits.
    ProtocolError = 3,
    /// The device key was revoked (logout / device removed).
    Revoked = 4,
    /// The heartbeat detected a dead peer.
    Timeout = 5,
}

impl CloseReason {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::Replaced,
            2 => Self::Shutdown,
            3 => Self::ProtocolError,
            4 => Self::Revoked,
            5 => Self::Timeout,
            _ => Self::Normal,
        }
    }
}
