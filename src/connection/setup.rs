//! Raw link I/O used before a connection is established:
//! version exchange, Noise handshake and the authentication phase.

use super::cipher::{RxCipher, TxCipher};
use crate::crypto::{Keypair, NoiseHandshake, PublicKey};
use crate::error::TransportError;
use crate::frame::{ChunkHeader, ChunkKind, Priority, encode_chunk};
use crate::link::{Link, LinkMessage};
use futures_util::{SinkExt, StreamExt};

/// Close a link whose setup failed; the setup error is what the caller reports.
pub(crate) async fn abandon<L: Link>(link: &mut L) {
    if let Err(e) = link.close().await {
        tracing::debug!(error = %e, "closing a link after a failed setup");
    }
}

pub(crate) const PROTOCOL_ACCEPTED: &str = "PROTOCOL_ACCEPTED";
pub(crate) const PROTOCOL_REJECTED: &str = "PROTOCOL_REJECTED";

/// Validate a protocol name or version: ASCII alphanumerics, `.`, `-`, `_`.
pub(crate) fn validate_protocol_string(what: &str, value: &str) -> Result<(), TransportError> {
    let valid = !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(TransportError::InvalidConfig(format!(
            "{what} must be non-empty and contain only alphanumerics, '.', '-', '_': {value:?}"
        )))
    }
}

pub(crate) async fn send_text<L: Link>(link: &mut L, text: String) -> Result<(), TransportError> {
    link.send(LinkMessage::Text(text)).await
}

pub(crate) async fn recv_text<L: Link>(link: &mut L) -> Result<String, TransportError> {
    recv(link, "text", |message| match message {
        LinkMessage::Text(text) => Some(text),
        LinkMessage::Binary(_) => None,
    })
    .await
}

pub(crate) async fn recv_binary<L: Link>(link: &mut L) -> Result<Vec<u8>, TransportError> {
    recv(link, "binary", |message| match message {
        LinkMessage::Binary(bytes) => Some(bytes),
        LinkMessage::Text(_) => None,
    })
    .await
}

/// The next message of the kind `pick` accepts; any other kind fails the handshake.
async fn recv<L: Link, T>(
    link: &mut L,
    kind: &str,
    pick: impl FnOnce(LinkMessage) -> Option<T>,
) -> Result<T, TransportError> {
    match link.next().await {
        Some(Ok(message)) => pick(message)
            .ok_or_else(|| TransportError::HandshakeFailed(format!("expected {kind} message"))),
        Some(Err(e)) => Err(e),
        None => Err(TransportError::ConnectionLost),
    }
}

/// Client side Noise XX handshake. Returns the server static key and cipher halves.
pub(crate) async fn noise_initiator<L: Link>(
    link: &mut L,
    local: &Keypair,
) -> Result<(PublicKey, TxCipher, RxCipher), TransportError> {
    let mut hs = NoiseHandshake::initiator(local)?;
    link.send(LinkMessage::Binary(hs.write()?)).await?;
    hs.read(&recv_binary(link).await?)?;
    link.send(LinkMessage::Binary(hs.write()?)).await?;
    let remote = hs.remote_static()?;
    let (tx, rx) = hs.into_transport()?;
    Ok((remote, TxCipher::Noise(tx), RxCipher::Noise(rx)))
}

/// Server side Noise XX handshake. Returns the client static key and cipher halves.
#[cfg(feature = "server")]
pub(crate) async fn noise_responder<L: Link>(
    link: &mut L,
    local: &Keypair,
) -> Result<(PublicKey, TxCipher, RxCipher), TransportError> {
    let mut hs = NoiseHandshake::responder(local)?;
    hs.read(&recv_binary(link).await?)?;
    link.send(LinkMessage::Binary(hs.write()?)).await?;
    hs.read(&recv_binary(link).await?)?;
    let remote = hs.remote_static()?;
    let (tx, rx) = hs.into_transport()?;
    Ok((remote, TxCipher::Noise(tx), RxCipher::Noise(rx)))
}

/// Test-only exchange of static keys in clear text (no encryption, no proof of possession).
#[cfg(feature = "insecure-plain")]
pub(crate) async fn plain_exchange<L: Link>(
    link: &mut L,
    local: &Keypair,
    initiator: bool,
) -> Result<(PublicKey, TxCipher, RxCipher), TransportError> {
    let own = LinkMessage::Binary(local.public.as_bytes().to_vec());
    let remote = if initiator {
        link.send(own).await?;
        recv_binary(link).await?
    } else {
        let remote = recv_binary(link).await?;
        link.send(own).await?;
        remote
    };
    Ok((
        PublicKey::from_slice(&remote)?,
        TxCipher::Plain,
        RxCipher::Plain,
    ))
}

/// Send one authentication message: `[code] ++ payload` in a single `Auth` chunk.
pub(crate) async fn send_auth<L: Link>(
    link: &mut L,
    tx: &mut TxCipher,
    code: u8,
    payload: &[u8],
    chunk_size: usize,
) -> Result<(), TransportError> {
    if payload.len() + 1 > chunk_size {
        return Err(TransportError::MessageTooLarge { max: chunk_size });
    }
    let mut body = Vec::with_capacity(payload.len() + 1);
    body.push(code);
    body.extend_from_slice(payload);
    let header = ChunkHeader::new(ChunkKind::Auth, Priority::RealTime, 0, true);
    let sealed = tx.seal(&encode_chunk(&header, &body))?;
    link.send(LinkMessage::Binary(sealed)).await
}

/// Receive one authentication message.
pub(crate) async fn recv_auth<L: Link>(
    link: &mut L,
    rx: &mut RxCipher,
) -> Result<(u8, Vec<u8>), TransportError> {
    let data = recv_binary(link).await?;
    let plain = rx.open(&data)?;
    let (header, body) = ChunkHeader::parse(&plain)?;
    if header.kind == ChunkKind::Close {
        return Err(TransportError::ConnectionLost);
    }
    if header.kind != ChunkKind::Auth || !header.fin {
        return Err(TransportError::Protocol(format!(
            "expected auth chunk, got {:?}",
            header.kind
        )));
    }
    let (&code, rest) = body
        .split_first()
        .ok_or_else(|| TransportError::Protocol("empty auth message".into()))?;
    Ok((code, rest.to_vec()))
}
