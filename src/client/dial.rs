//! Establishing one client connection: link, version exchange, Noise XX, key check, auth.

use super::config::ClientConfig;
use super::profile::{Endpoint, EndpointKind};
use crate::auth::{ClientAuth, client_code, server_code};
use crate::connection::setup::{
    PROTOCOL_ACCEPTED, PROTOCOL_REJECTED, noise_initiator, recv_auth, recv_text, send_auth,
    send_text,
};
use crate::connection::{ConnectionId, Core, Inbound, RxCipher, TxCipher};
use crate::crypto::{Keypair, PublicKey};
use crate::error::TransportError;
use crate::link::{self, Link};
use crate::runtime::timeout;
use futures_util::SinkExt;
use std::sync::Arc;
use tokio::sync::mpsc;

pub(crate) struct Dialed {
    pub core: Arc<Core>,
    pub inbound: mpsc::Receiver<Inbound>,
    pub server_key: PublicKey,
    pub auth_payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DialError {
    /// Try the next endpoint / retry later.
    Transient(TransportError),
    VersionMismatch {
        client: String,
        server: String,
    },
    ServerKeyMismatch {
        expected: String,
        actual: String,
    },
    Unauthorized,
}

impl From<TransportError> for DialError {
    fn from(e: TransportError) -> Self {
        Self::Transient(e)
    }
}

pub(crate) async fn dial(
    endpoint: &Endpoint,
    pinned: Option<PublicKey>,
    device: &Keypair,
    config: &ClientConfig,
    auth: &dyn ClientAuth,
) -> Result<Dialed, DialError> {
    let connect_timeout = match endpoint.kind {
        EndpointKind::Local { .. } => config.connect_timeout_local,
        EndpointKind::Remote | EndpointKind::Dev => config.connect_timeout_remote,
    };
    let mut link = timeout(connect_timeout, link::connect(&endpoint.url))
        .await
        .map_err(|_| TransportError::ConnectionFailed("connect timed out".into()))??;

    let result = timeout(
        config.handshake_timeout,
        handshake(&mut link, pinned, device, config, auth),
    )
    .await;
    match result {
        Ok(Ok((server_key, auth_payload, tx, rx))) => {
            let (core, inbound) = Core::start(link, tx, rx, config.limits(), ConnectionId::next());
            Ok(Dialed {
                core,
                inbound,
                server_key,
                auth_payload,
            })
        }
        Ok(Err(e)) => {
            let _ = link.close().await;
            Err(e)
        }
        Err(_) => {
            let _ = link.close().await;
            Err(DialError::Transient(TransportError::HandshakeFailed(
                "handshake timed out".into(),
            )))
        }
    }
}

async fn handshake<L: Link>(
    link: &mut L,
    pinned: Option<PublicKey>,
    device: &Keypair,
    config: &ClientConfig,
    auth: &dyn ClientAuth,
) -> Result<(PublicKey, Vec<u8>, TxCipher, RxCipher), DialError> {
    // 1. Version exchange.
    send_text(
        link,
        format!("{} {}", config.protocol_name, config.protocol_version),
    )
    .await?;
    let reply = recv_text(link).await?;
    if reply.trim() != PROTOCOL_ACCEPTED {
        if let Some(server) = reply.strip_prefix(PROTOCOL_REJECTED) {
            return Err(DialError::VersionMismatch {
                client: config.protocol_version.clone(),
                server: server.trim().to_string(),
            });
        }
        return Err(TransportError::HandshakeFailed(format!("unexpected reply {reply:?}")).into());
    }

    // 2. Noise XX with the persistent device key.
    #[cfg(feature = "insecure-plain")]
    let (server_key, mut tx, mut rx) = if config.insecure_plain {
        crate::connection::setup::plain_exchange(link, device, true).await?
    } else {
        noise_initiator(link, device).await?
    };
    #[cfg(not(feature = "insecure-plain"))]
    let (server_key, mut tx, mut rx) = noise_initiator(link, device).await?;

    // 3. Server key pinning (TOFU when nothing is pinned yet).
    if let Some(expected) = pinned
        && expected != server_key
    {
        return Err(DialError::ServerKeyMismatch {
            expected: expected.fingerprint(),
            actual: server_key.fingerprint(),
        });
    }

    // 4. Authentication.
    let chunk = config.chunk_size;
    send_auth(
        link,
        &mut tx,
        client_code::HELLO,
        &auth.hello().await,
        chunk,
    )
    .await?;
    let (mut code, mut body) = recv_auth(link, &mut rx).await?;
    if code == server_code::CREDENTIALS_REQUIRED {
        let Some(credentials) = auth.credentials().await else {
            return Err(DialError::Unauthorized);
        };
        send_auth(link, &mut tx, client_code::CREDENTIALS, &credentials, chunk).await?;
        (code, body) = recv_auth(link, &mut rx).await?;
    }
    match code {
        server_code::ACCEPTED => {
            auth.on_accepted(&body).await;
            Ok((server_key, body, tx, rx))
        }
        server_code::REJECTED => {
            auth.on_rejected(&body).await;
            Err(DialError::Unauthorized)
        }
        other => Err(TransportError::Protocol(format!("unexpected auth code {other}")).into()),
    }
}
