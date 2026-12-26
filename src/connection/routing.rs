//! Pure inbound message routing shared by the async and blocking adapters.

use crate::error::TransportError;
use crate::frame::{ChunkKind, ErrorCode, Priority};
use pv_link_core::ids::{Role, owner};

/// Message received from the peer over an established connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Incoming {
    /// A request; answer with `respond`, `stream_item` + `stream_end`, or `send_error`.
    Request {
        id: u32,
        priority: Priority,
        payload: Vec<u8>,
    },
    /// One item of the peer's request upload body.
    Body { id: u32, payload: Vec<u8> },
    /// End of the peer's request upload body (`error` is `Some` on a non-empty error payload).
    BodyEnd { id: u32, error: Option<Vec<u8>> },
    /// An uncorrelated event from the peer.
    Event {
        priority: Priority,
        payload: Vec<u8>,
    },
    /// The peer cancelled request / stream `id`.
    Cancel { id: u32 },
}

/// Destination of one inbound logical message determined by its kind, id parity and our role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MessageRoute {
    /// Uncorrelated event (`Event` or legacy `ClientEvent`).
    Event,
    /// New request started by the peer.
    PeerRequest,
    /// Upload body item for a peer request.
    PeerBody,
    /// End of upload body for a peer request.
    PeerBodyEnd,
    /// Cancellation of a peer request.
    PeerCancel,
    /// Streamed response item for one of our requests.
    AnswerStreamItem,
    /// Terminal answer (`Response`, `StreamEnd`, `Error`) for one of our requests.
    AnswerTerminal,
    /// Unexpected kind / id combination; ignore.
    Ignore,
}

/// What to do with an inbound message that exceeded `max_message_size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TooLargeRoute {
    /// Fail our pending request with `MessageTooLarge` and send `Cancel`.
    FailAndCancel,
    /// Refuse the peer's request with `ErrorCode::MessageTooLarge`.
    Refuse,
    /// Drop without replying.
    Drop,
}

/// Decide where an inbound message goes from its kind, id parity and our [`Role`].
pub(crate) fn route_message(kind: ChunkKind, id: u32, my_role: Role) -> MessageRoute {
    let peer_role = my_role.peer();
    let id_owner = owner(id);
    match kind {
        ChunkKind::Event | ChunkKind::ClientEvent => MessageRoute::Event,
        _ if id_owner == Some(peer_role) => match kind {
            ChunkKind::Request => MessageRoute::PeerRequest,
            ChunkKind::StreamItem => MessageRoute::PeerBody,
            ChunkKind::StreamEnd => MessageRoute::PeerBodyEnd,
            ChunkKind::Cancel => MessageRoute::PeerCancel,
            _ => MessageRoute::Ignore,
        },
        _ if id_owner == Some(my_role) => match kind {
            ChunkKind::StreamItem => MessageRoute::AnswerStreamItem,
            ChunkKind::Response | ChunkKind::StreamEnd | ChunkKind::Error => {
                MessageRoute::AnswerTerminal
            }
            _ => MessageRoute::Ignore,
        },
        _ => MessageRoute::Ignore,
    }
}

/// Decide how to handle an oversized inbound message from its kind, id parity and our [`Role`].
pub(crate) fn route_too_large(kind: ChunkKind, id: u32, my_role: Role) -> TooLargeRoute {
    let id_owner = owner(id);
    if id_owner == Some(my_role) {
        TooLargeRoute::FailAndCancel
    } else if id_owner == Some(my_role.peer())
        && matches!(kind, ChunkKind::Request | ChunkKind::StreamItem)
    {
        TooLargeRoute::Refuse
    } else {
        TooLargeRoute::Drop
    }
}

/// The error an `Error` chunk from the peer stands for.
pub(crate) fn refusal(payload: &[u8], max: usize) -> TransportError {
    match payload.first().copied().and_then(ErrorCode::from_u8) {
        Some(ErrorCode::MessageTooLarge) => TransportError::MessageTooLarge { max },
        _ => TransportError::Protocol("peer refused the request".into()),
    }
}

/// Encode the optional error payload of a `StreamEnd` chunk (non-empty bytes signal an error).
pub(crate) fn stream_end_payload(error: Option<Vec<u8>>) -> Vec<u8> {
    match error {
        Some(e) if e.is_empty() => vec![0],
        Some(e) => e,
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_route_regardless_of_id_and_role() {
        for role in [Role::Dialer, Role::Acceptor] {
            for kind in [ChunkKind::Event, ChunkKind::ClientEvent] {
                assert_eq!(route_message(kind, 0, role), MessageRoute::Event);
                assert_eq!(route_message(kind, 1, role), MessageRoute::Event);
            }
        }
    }

    #[test]
    fn peer_owned_ids_route_to_peer_request_variants() {
        // Dialer sees acceptor's even ids as peer requests.
        assert_eq!(
            route_message(ChunkKind::Request, 2, Role::Dialer),
            MessageRoute::PeerRequest
        );
        assert_eq!(
            route_message(ChunkKind::StreamItem, 2, Role::Dialer),
            MessageRoute::PeerBody
        );
        assert_eq!(
            route_message(ChunkKind::StreamEnd, 2, Role::Dialer),
            MessageRoute::PeerBodyEnd
        );
        assert_eq!(
            route_message(ChunkKind::Cancel, 2, Role::Dialer),
            MessageRoute::PeerCancel
        );
        assert_eq!(
            route_message(ChunkKind::Response, 2, Role::Dialer),
            MessageRoute::Ignore
        );
    }

    #[test]
    fn own_ids_route_to_answers() {
        // Dialer owns odd ids.
        assert_eq!(
            route_message(ChunkKind::StreamItem, 1, Role::Dialer),
            MessageRoute::AnswerStreamItem
        );
        for kind in [ChunkKind::Response, ChunkKind::StreamEnd, ChunkKind::Error] {
            assert_eq!(
                route_message(kind, 1, Role::Dialer),
                MessageRoute::AnswerTerminal
            );
        }
        assert_eq!(
            route_message(ChunkKind::Request, 1, Role::Dialer),
            MessageRoute::Ignore
        );
        assert_eq!(
            route_message(ChunkKind::Request, 0, Role::Dialer),
            MessageRoute::Ignore
        );
    }

    #[test]
    fn too_large_routes_by_owner_and_kind() {
        assert_eq!(
            route_too_large(ChunkKind::Response, 1, Role::Dialer),
            TooLargeRoute::FailAndCancel
        );
        assert_eq!(
            route_too_large(ChunkKind::Request, 2, Role::Dialer),
            TooLargeRoute::Refuse
        );
        assert_eq!(
            route_too_large(ChunkKind::StreamItem, 2, Role::Dialer),
            TooLargeRoute::Refuse
        );
        assert_eq!(
            route_too_large(ChunkKind::Cancel, 2, Role::Dialer),
            TooLargeRoute::Drop
        );
        assert_eq!(
            route_too_large(ChunkKind::Event, 0, Role::Dialer),
            TooLargeRoute::Drop
        );
    }

    #[test]
    fn refusals_name_too_large_messages_and_nothing_else() {
        let too_large = [ErrorCode::MessageTooLarge as u8];
        assert_eq!(
            refusal(&too_large, 8),
            TransportError::MessageTooLarge { max: 8 }
        );
        for payload in [&[][..], &[ErrorCode::Unavailable as u8], &[0], &[99]] {
            assert!(matches!(refusal(payload, 8), TransportError::Protocol(_)));
        }
    }
}
