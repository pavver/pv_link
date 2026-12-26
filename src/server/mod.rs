//! Server side: accept one WebSocket, run version exchange, Noise XX and authentication.

mod config;
mod handle;

pub use crate::connection::{Incoming, ResponseStream};
pub use config::ServerConfig;
pub use handle::{ConnectionHandle, IncomingReceiver};

use crate::auth::ServerAuth;
use crate::connection::setup::{abandon, receive};
use crate::connection::{ConnectionId, Core, Peer};
use crate::crypto::PublicKey;
use crate::error::TransportError;
use crate::link::{Link, TungsteniteLink};
use futures_util::{Sink, SinkExt, Stream};
use pv_link_core::ids::Role;
use pv_link_core::setup::{Established, ServerNext, ServerSetup, SetupError};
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
    let done = result.unwrap_or_else(|_elapsed| {
        Err(TransportError::HandshakeFailed(
            "handshake timed out".into(),
        ))
    });
    let done = match done {
        Ok(done) => done,
        Err(e) => {
            abandon(&mut link).await;
            return Err(e);
        }
    };

    let id = ConnectionId::next();
    let (core, inbound) = Core::start(
        link,
        done.tx,
        done.rx,
        config.limits(),
        done.peer_limits,
        id,
    );
    let (peer, incoming_rx) = Peer::start(core, inbound, Role::Acceptor);
    let handle = ConnectionHandle {
        peer: Arc::clone(&peer),
        peer_key: done.peer_key,
    };
    tracing::debug!(connection = %id, peer = %done.peer_key, "client connected");
    Ok(ServerConnection {
        id,
        peer_key: done.peer_key,
        auth_payload: done.payload,
        incoming: IncomingReceiver {
            rx: incoming_rx,
            peer,
        },
        handle,
    })
}

/// Run the core's server setup over the link, asking the auth hook when it is needed.
async fn handshake<L: Link>(
    link: &mut L,
    config: &ServerConfig,
    auth: &dyn ServerAuth,
) -> Result<Established, TransportError> {
    let (name, version) = (&config.protocol_name, &config.protocol_version);
    let setup = ServerSetup::new(
        name,
        version,
        &config.server_key,
        config.limits().to_limits(),
    );
    #[cfg(feature = "insecure-plain")]
    let setup = if config.insecure_plain {
        setup.insecure_plain()
    } else {
        setup
    };
    let mut setup = setup;
    let mut peer = None;
    loop {
        let step = match setup.next_step() {
            Ok(ServerNext::Send(message)) => {
                link.send(message).await?;
                Ok(())
            }
            Ok(ServerNext::Receive) => setup.on_message(receive(link).await?),
            Ok(ServerNext::Hello { peer_key, payload }) => {
                peer = Some(peer_key);
                setup.decide(auth.on_hello(&peer_key, &payload).await)
            }
            Ok(ServerNext::Credentials { peer_key, payload }) => {
                setup.decide(auth.on_credentials(&peer_key, &payload).await)
            }
            Ok(ServerNext::Done(done)) => {
                return Ok(done);
            }
            Err(error) => Err(error),
        };
        if let Err(error) = step {
            if let (SetupError::Rejected { .. }, Some(peer)) = (&error, peer) {
                tracing::debug!(peer = %peer, "authentication rejected");
            }
            return Err(error.into());
        }
    }
}
