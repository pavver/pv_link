//! Establishing one client connection: link, version exchange, Noise XX, key check, auth.

use super::config::ClientConfig;
use super::profile::{Endpoint, EndpointKind};
use crate::auth::ClientAuth;
use crate::connection::setup::{abandon, receive};
use crate::connection::{ConnectionId, Core, Inbound};
use crate::crypto::{Keypair, PublicKey};
use crate::error::TransportError;
use crate::link::{self, Link};
use crate::runtime::timeout;
use futures_util::SinkExt;
use pv_link_core::setup::{ClientNext, ClientSetup, Established, SetupError};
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
    let error = match result {
        Ok(Ok(done)) => {
            let (core, inbound) = Core::start(
                link,
                done.tx,
                done.rx,
                config.limits(),
                done.peer_limits,
                ConnectionId::next(),
            );
            return Ok(Dialed {
                core,
                inbound,
                server_key: done.peer_key,
                auth_payload: done.payload,
            });
        }
        Ok(Err(e)) => e,
        Err(_) => DialError::Transient(TransportError::HandshakeFailed(
            "handshake timed out".into(),
        )),
    };
    abandon(&mut link).await;
    Err(error)
}

impl From<SetupError> for DialError {
    /// Version, key and authorization failures stop the client; anything else is retried.
    fn from(error: SetupError) -> Self {
        match TransportError::from(error) {
            TransportError::VersionMismatch { client, server } => {
                Self::VersionMismatch { client, server }
            }
            TransportError::ServerKeyMismatch { expected, actual } => {
                Self::ServerKeyMismatch { expected, actual }
            }
            TransportError::Unauthorized => Self::Unauthorized,
            other => Self::Transient(other),
        }
    }
}

/// Run the core's client setup over the link, asking the auth hook when it is needed.
async fn handshake<L: Link>(
    link: &mut L,
    pinned: Option<PublicKey>,
    device: &Keypair,
    config: &ClientConfig,
    auth: &dyn ClientAuth,
) -> Result<Established, DialError> {
    let name = &config.protocol_name;
    let setup = ClientSetup::new(
        name,
        &config.protocol_version,
        device,
        pinned,
        config.limits().to_limits(),
    );
    #[cfg(feature = "insecure-plain")]
    let setup = if config.insecure_plain {
        setup.insecure_plain()
    } else {
        setup
    };
    let mut setup = setup;
    loop {
        let step = match setup.next_step() {
            Ok(ClientNext::Send(message)) => {
                link.send(message).await?;
                Ok(())
            }
            Ok(ClientNext::Receive) => setup.on_message(receive(link).await?),
            Ok(ClientNext::Hello) => setup.hello(&auth.hello().await),
            Ok(ClientNext::Credentials) => setup.credentials(auth.credentials().await.as_deref()),
            Ok(ClientNext::Done(done)) => {
                auth.on_accepted(&done.payload).await;
                return Ok(done);
            }
            Err(error) => Err(error),
        };
        if let Err(error) = step {
            if let SetupError::Rejected { reason } = &error {
                auth.on_rejected(reason).await;
            }
            return Err(error.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_failed_link_is_worth_another_try() {
        let failed = SetupError::Failed(pv_link_core::Error::Closed);
        assert_eq!(
            DialError::from(failed),
            DialError::Transient(TransportError::ConnectionLost)
        );
        let mismatch = SetupError::VersionMismatch {
            client: "1".into(),
            server: "2".into(),
        };
        assert_eq!(
            DialError::from(mismatch),
            DialError::VersionMismatch {
                client: "1".into(),
                server: "2".into(),
            }
        );
        let key = pv_link_core::Keypair::generate().expect("test key").public;
        let pin = SetupError::ServerKeyMismatch {
            expected: key,
            actual: key,
        };
        assert_eq!(
            DialError::from(pin),
            DialError::ServerKeyMismatch {
                expected: key.fingerprint(),
                actual: key.fingerprint(),
            }
        );
        assert_eq!(
            DialError::from(SetupError::NoCredentials),
            DialError::Unauthorized
        );
    }
}
