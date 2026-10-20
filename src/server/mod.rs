//! Server side: accept one WebSocket, run version exchange, Noise XX and authentication.

mod config;
mod handle;

pub use config::ServerConfig;
pub use handle::{ConnectionHandle, Incoming, IncomingReceiver};

use crate::auth::{AuthDecision, ServerAuth, client_code, server_code};
use crate::connection::setup::{
    PROTOCOL_ACCEPTED, PROTOCOL_REJECTED, noise_responder, recv_auth, recv_text, send_auth,
    send_text,
};
use crate::connection::{ConnectionId, Core, RxCipher, TxCipher};
use crate::crypto::PublicKey;
use crate::error::TransportError;
use crate::link::{Link, TungsteniteLink};
use futures_util::{Sink, SinkExt, Stream};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::Arc;
use tokio_tungstenite::tungstenite::protocol::Message;

/// An authenticated client connection.
pub struct ServerConnection {
    pub id: ConnectionId,
    /// Static Noise key of the client device.
    pub peer_key: PublicKey,
    /// `AuthDecision::Accepted.payload`.
    pub auth_payload: Vec<u8>,
    pub handle: ConnectionHandle,
    pub incoming: IncomingReceiver,
}

/// Accept a client over any tungstenite-message socket (tokio-tungstenite, axum adapter).
///
/// Closing the previous connection of the same device (`CloseReason::Replaced`)
/// is the caller's job; use `peer_key` to find it.
pub async fn accept<S, E>(
    ws: S,
    config: Arc<ServerConfig>,
    auth: Arc<dyn ServerAuth>,
) -> Result<ServerConnection, TransportError>
where
    S: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin + Send + 'static,
    E: Display + Send + 'static,
{
    let mut link = TungsteniteLink::new(ws);
    let result = crate::runtime::timeout(
        config.handshake_timeout,
        handshake(&mut link, &config, auth.as_ref()),
    )
    .await;
    let (peer_key, auth_payload, tx, rx) = match result {
        Ok(Ok(done)) => done,
        Ok(Err(e)) => {
            let _ = link.close().await;
            return Err(e);
        }
        Err(_) => {
            let _ = link.close().await;
            return Err(TransportError::HandshakeFailed(
                "handshake timed out".into(),
            ));
        }
    };

    let id = ConnectionId::next();
    let (core, inbound) = Core::start(link, tx, rx, config.limits(), id);
    let handle = ConnectionHandle {
        core,
        peer_key,
        inflight: Arc::new(Mutex::new(HashMap::new())),
    };
    tracing::debug!(connection = %id, peer = %peer_key, "client connected");
    Ok(ServerConnection {
        id,
        peer_key,
        auth_payload,
        incoming: IncomingReceiver {
            rx: inbound,
            handle: handle.clone(),
        },
        handle,
    })
}

async fn handshake<L: Link>(
    link: &mut L,
    config: &ServerConfig,
    auth: &dyn ServerAuth,
) -> Result<(PublicKey, Vec<u8>, TxCipher, RxCipher), TransportError> {
    // 1. Version exchange.
    let hello = recv_text(link).await?;
    let (name, version) = hello.split_once(' ').unwrap_or((hello.as_str(), ""));
    let version = version.trim();
    if name != config.protocol_name || version != config.protocol_version {
        send_text(
            link,
            format!("{PROTOCOL_REJECTED} {}", config.protocol_version),
        )
        .await?;
        return Err(TransportError::VersionMismatch {
            client: version.to_string(),
            server: config.protocol_version.clone(),
        });
    }
    send_text(link, PROTOCOL_ACCEPTED.to_string()).await?;

    // 2. Noise XX.
    #[cfg(feature = "insecure-plain")]
    let (peer_key, mut tx, mut rx) = if config.insecure_plain {
        crate::connection::setup::plain_exchange(link, &config.server_key, false).await?
    } else {
        noise_responder(link, &config.server_key).await?
    };
    #[cfg(not(feature = "insecure-plain"))]
    let (peer_key, mut tx, mut rx) = noise_responder(link, &config.server_key).await?;

    // 3. Authentication.
    let (code, hello) = recv_auth(link, &mut rx).await?;
    if code != client_code::HELLO {
        return Err(TransportError::Protocol("expected auth hello".into()));
    }
    let mut decision = auth.on_hello(&peer_key, &hello).await;
    if decision == AuthDecision::CredentialsRequired {
        send_auth(
            link,
            &mut tx,
            server_code::CREDENTIALS_REQUIRED,
            &[],
            config.chunk_size,
        )
        .await?;
        let (code, credentials) = recv_auth(link, &mut rx).await?;
        if code != client_code::CREDENTIALS {
            return Err(TransportError::Protocol("expected credentials".into()));
        }
        decision = match auth.on_credentials(&peer_key, &credentials).await {
            AuthDecision::CredentialsRequired => AuthDecision::Rejected { reason: Vec::new() },
            other => other,
        };
    }
    match decision {
        AuthDecision::Accepted { payload } => {
            send_auth(
                link,
                &mut tx,
                server_code::ACCEPTED,
                &payload,
                config.chunk_size,
            )
            .await?;
            Ok((peer_key, payload, tx, rx))
        }
        AuthDecision::Rejected { reason } => {
            send_auth(
                link,
                &mut tx,
                server_code::REJECTED,
                &reason,
                config.chunk_size,
            )
            .await?;
            tracing::debug!(peer = %peer_key, "authentication rejected");
            Err(TransportError::Unauthorized)
        }
        AuthDecision::CredentialsRequired => Err(TransportError::Unauthorized),
    }
}
