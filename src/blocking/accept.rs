//! Server configuration, synchronous auth hook, and blocking `ServerSetup` driver.

use super::conn::{BlockingConnection, build_shared, connection_thread};
use super::io::io_loop;
use super::link::{FrameLink, drive_until};
use super::pushed::{FrameFeeder, FrameSink, pushed_pair};
use crate::auth::{AcceptAll, AuthDecision, NoAuth};
use crate::connection::setup::{finish_server_step, validate_protocol};
use crate::connection::{ConnectionId, ConnectionLimits, unclaimed};
use crate::crypto::{Keypair, PublicKey};
use crate::error::TransportError;
use parking_lot::Mutex;
use pv_link_core::ids::Role;
use pv_link_core::setup::{Established, ServerNext, ServerSetup};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Which authentication message the client sent during blocking server setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStep {
    /// Initial hello payload immediately after Noise XX.
    Hello,
    /// Credentials sent in reply to [`AuthDecision::CredentialsRequired`].
    Credentials,
}

/// Synchronous server-side authentication hook for
/// [`BlockingConnection::accept`](super::BlockingConnection::accept).
pub trait BlockingAcceptAuth: Send {
    /// Decide whether to accept, challenge for credentials, or reject the connecting client.
    fn authenticate(
        &mut self,
        peer_key: &PublicKey,
        step: AuthStep,
        payload: &[u8],
    ) -> AuthDecision;
}

impl BlockingAcceptAuth for NoAuth {
    fn authenticate(
        &mut self,
        _peer_key: &PublicKey,
        _step: AuthStep,
        _payload: &[u8],
    ) -> AuthDecision {
        AuthDecision::Accepted {
            payload: Vec::new(),
        }
    }
}

impl BlockingAcceptAuth for AcceptAll {
    fn authenticate(
        &mut self,
        _peer_key: &PublicKey,
        _step: AuthStep,
        _payload: &[u8],
    ) -> AuthDecision {
        AuthDecision::Accepted {
            payload: Vec::new(),
        }
    }
}

/// Configuration for [`BlockingConnection::accept`](super::BlockingConnection::accept).
#[derive(Debug, Clone)]
pub struct BlockingServerConfig {
    /// Expected application protocol name in the version line.
    pub protocol_name: String,
    /// Expected application protocol version in the version line.
    pub protocol_version: String,
    /// Static Noise keypair of this server.
    pub server_key: Keypair,
    /// Framing, queue, flow-control and heartbeat limits.
    pub limits: ConnectionLimits,
    /// Version exchange + Noise XX + authentication + settings timeout.
    pub handshake_timeout: Duration,
    /// Capacity of the bounded frame queue fed by [`FrameFeeder`](super::FrameFeeder).
    pub incoming_frame_capacity: usize,
    /// Stack size of the connection's thread in bytes; `None` takes the platform default, which on
    /// ESP-IDF (3 KiB) is too small for the Noise handshake.
    pub thread_stack: Option<usize>,
}

impl BlockingServerConfig {
    /// Create a validated server configuration with default limits and timeouts.
    pub fn new(
        protocol_name: impl Into<String>,
        protocol_version: impl Into<String>,
        server_key: Keypair,
    ) -> Result<Self, TransportError> {
        let config = Self {
            server_key,
            limits: ConnectionLimits::default(),
            handshake_timeout: Duration::from_secs(10),
            incoming_frame_capacity: 64,
            thread_stack: None,
            protocol_name: protocol_name.into(),
            protocol_version: protocol_version.into(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Check protocol strings, limits and incoming frame queue capacity.
    pub fn validate(&self) -> Result<(), TransportError> {
        validate_protocol(&self.protocol_name, &self.protocol_version)?;
        self.limits.validate()?;
        if self.incoming_frame_capacity == 0 {
            return Err(TransportError::InvalidConfig(
                "incoming_frame_capacity must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// Drive `ServerSetup` over any blocking [`FrameLink`] until `Established` or `deadline`.
pub(crate) fn run_server_setup<L: FrameLink>(
    link: &mut L,
    config: &BlockingServerConfig,
    auth: &mut dyn BlockingAcceptAuth,
    deadline: Instant,
) -> Result<Established, TransportError> {
    let mut setup = ServerSetup::new(
        &config.protocol_name,
        &config.protocol_version,
        &config.server_key,
        config.limits.to_limits(),
    );
    let mut peer = None;
    drive_until(deadline, |remaining| {
        drive_server_step(link, &mut setup, auth, &mut peer, remaining)
    })
}

fn drive_server_step<L: FrameLink>(
    link: &mut L,
    setup: &mut ServerSetup<'_>,
    auth: &mut dyn BlockingAcceptAuth,
    peer: &mut Option<PublicKey>,
    remaining: Duration,
) -> Result<Option<Established>, TransportError> {
    let step = match setup.next_step() {
        Ok(ServerNext::Send(msg)) => {
            link.send(msg)?;
            return Ok(None);
        }
        Ok(ServerNext::Receive) => {
            return receive_server_step(link, setup, *peer, remaining).map(|()| None);
        }
        Ok(ServerNext::Hello { peer_key, payload }) => {
            *peer = Some(peer_key);
            setup.decide(auth.authenticate(&peer_key, AuthStep::Hello, &payload))
        }
        Ok(ServerNext::Credentials { peer_key, payload }) => {
            setup.decide(auth.authenticate(&peer_key, AuthStep::Credentials, &payload))
        }
        Ok(ServerNext::Done(done)) => return Ok(Some(done)),
        Err(error) => Err(error),
    };
    finish_server_step(step, *peer).map(|()| None)
}

fn receive_server_step<L: FrameLink>(
    link: &mut L,
    setup: &mut ServerSetup<'_>,
    peer: Option<PublicKey>,
    remaining: Duration,
) -> Result<(), TransportError> {
    match link.recv(remaining)? {
        Some(msg) => finish_server_step(setup.on_message(msg), peer),
        None => Ok(()),
    }
}

impl BlockingConnection {
    /// Accept a peer whose WebSocket frames are pushed from outside (e.g. ESP-IDF `httpd`).
    ///
    /// Returns immediately with a [`FrameFeeder`] for the WebSocket callback and a one-shot
    /// receiver that yields the established [`BlockingConnection`] (or the setup error).
    /// Handshake and session I/O run on a single background thread as `Role::Acceptor`.
    pub fn accept(
        sink: Box<dyn FrameSink>,
        config: BlockingServerConfig,
        mut auth: impl BlockingAcceptAuth + 'static,
    ) -> Result<(FrameFeeder, mpsc::Receiver<Result<Self, TransportError>>), TransportError> {
        config.validate()?;
        let id = ConnectionId::next();
        let (feeder, mut link) = pushed_pair(sink, config.incoming_frame_capacity);
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let (handle_tx, handle_rx) = mpsc::sync_channel::<JoinHandle<()>>(1);
        let handle = connection_thread(id, config.thread_stack)
            .spawn(move || {
                let deadline = Instant::now() + config.handshake_timeout;
                let done = match run_server_setup(&mut link, &config, &mut auth, deadline) {
                    Ok(done) => done,
                    Err(err) => {
                        link.close();
                        unclaimed(ready_tx.send(Err(err)), "blocking accept error");
                        return;
                    }
                };
                let io_handle = match handle_rx.recv() {
                    Ok(h) => Some(h),
                    Err(e) => {
                        tracing::debug!(connection = %id, error = %e, "missing io thread handle");
                        None
                    }
                };
                let (shared, peer_key, auth_payload) =
                    build_shared(id, Role::Acceptor, done, config.limits);
                let io_shared = Arc::clone(&shared);
                let conn = Self {
                    shared,
                    peer_key,
                    auth_payload,
                    io_thread: Mutex::new(io_handle),
                };
                if ready_tx.send(Ok(conn)).is_err() {
                    link.close();
                    io_shared.finish();
                    return;
                }
                io_loop(io_shared, link);
            })
            .map_err(|e| TransportError::ConnectionFailed(format!("spawn accept thread: {e}")))?;
        unclaimed(handle_tx.send(handle), "accept io thread handle");
        Ok((feeder, ready_rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::pushed::{FrameFeeder, FrameSink, pushed_pair};
    use crate::blocking::setup::{BlockingAuth, BlockingConfig, run_setup};
    use std::thread;

    /// Connect two `PushedLink` ends in memory so `run_setup` and `run_server_setup` talk directly.
    fn link_pair() -> (
        crate::blocking::pushed::PushedLink,
        crate::blocking::pushed::PushedLink,
    ) {
        let (a_sink_tx, a_sink_rx) = std::sync::mpsc::sync_channel::<FrameFeeder>(1);
        let (b_sink_tx, b_sink_rx) = std::sync::mpsc::sync_channel::<FrameFeeder>(1);
        struct DeferredSink {
            peer: parking_lot::Mutex<Option<FrameFeeder>>,
            rx: parking_lot::Mutex<std::sync::mpsc::Receiver<FrameFeeder>>,
        }
        impl DeferredSink {
            fn with_peer<T>(&self, f: impl FnOnce(&FrameFeeder) -> T) -> std::io::Result<T> {
                let mut guard = self.peer.lock();
                if guard.is_none() {
                    let feeder =
                        self.rx.lock().recv().map_err(|_| {
                            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "init")
                        })?;
                    *guard = Some(feeder);
                }
                Ok(f(guard.as_ref().expect("initialized above")))
            }
        }
        impl FrameSink for DeferredSink {
            fn send_binary(&self, bytes: &[u8]) -> std::io::Result<()> {
                self.with_peer(|p| p.feed(bytes.to_vec()))?
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
            }
            fn send_text(&self, text: &str) -> std::io::Result<()> {
                self.with_peer(|p| p.feed_text(text.to_string()))?
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
            }
            fn close(&self) {
                if let Ok(()) = self.with_peer(|p| p.disconnected()) {}
            }
        }
        let (a_feeder, a_link) = pushed_pair(
            Box::new(DeferredSink {
                peer: parking_lot::Mutex::new(None),
                rx: parking_lot::Mutex::new(a_sink_rx),
            }),
            16,
        );
        let (b_feeder, b_link) = pushed_pair(
            Box::new(DeferredSink {
                peer: parking_lot::Mutex::new(None),
                rx: parking_lot::Mutex::new(b_sink_rx),
            }),
            16,
        );
        a_sink_tx.send(b_feeder).expect("wire a->b");
        b_sink_tx.send(a_feeder).expect("wire b->a");
        (a_link, b_link)
    }

    #[test]
    fn server_config_validates_protocol_limits_and_queue_capacity() -> Result<(), TransportError> {
        let key = Keypair::generate()?;
        assert!(matches!(
            BlockingServerConfig::new("BAD NAME", "1", key.clone()),
            Err(TransportError::InvalidConfig(_))
        ));
        let mut cfg = BlockingServerConfig::new("APP", "1", key)?;
        cfg.incoming_frame_capacity = 0;
        assert!(matches!(
            cfg.validate(),
            Err(TransportError::InvalidConfig(_))
        ));
        Ok(())
    }

    #[test]
    fn server_setup_supports_credentials_challenge_and_timeout() -> Result<(), TransportError> {
        struct RequirePin;
        impl BlockingAcceptAuth for RequirePin {
            fn authenticate(
                &mut self,
                _peer_key: &PublicKey,
                step: AuthStep,
                payload: &[u8],
            ) -> AuthDecision {
                match step {
                    AuthStep::Hello => AuthDecision::CredentialsRequired,
                    AuthStep::Credentials if payload == b"secret" => AuthDecision::Accepted {
                        payload: b"welcome".to_vec(),
                    },
                    AuthStep::Credentials => AuthDecision::Rejected {
                        reason: b"bad-pin".to_vec(),
                    },
                }
            }
        }

        struct PinClient;
        impl BlockingAuth for PinClient {
            fn credentials(&mut self) -> Option<Vec<u8>> {
                Some(b"secret".to_vec())
            }
        }

        let server_key = Keypair::generate()?;
        let client_key = Keypair::generate()?;
        let server_cfg = BlockingServerConfig::new("APP", "1", server_key.clone())?;
        let mut client_cfg = BlockingConfig::new("ws://127.0.0.1:80/ws", "APP", "1")?;
        client_cfg.pinned_server_key = Some(server_key.public);

        let (mut client_link, mut server_link) = link_pair();
        let deadline = Instant::now() + Duration::from_secs(5);
        let server_thread = thread::spawn(move || {
            let mut auth = RequirePin;
            run_server_setup(&mut server_link, &server_cfg, &mut auth, deadline)
        });

        let mut client_auth = PinClient;
        let client_done = run_setup(
            &mut client_link,
            &client_key,
            &client_cfg,
            &mut client_auth,
            deadline,
        )?;
        let server_done = server_thread.join().expect("server setup")?;

        assert_eq!(client_done.payload, b"welcome");
        assert_eq!(server_done.peer_key, client_key.public);

        // Silent link times out cleanly.
        let (_feeder, mut silent_link) = pushed_pair(Box::new(DummySink), 1);
        let cfg = BlockingServerConfig::new("APP", "1", server_key)?;
        let res = run_server_setup(
            &mut silent_link,
            &cfg,
            &mut NoAuth,
            Instant::now() + Duration::from_millis(20),
        );
        assert!(matches!(res, Err(TransportError::HandshakeFailed(_))));
        Ok(())
    }

    struct DummySink;
    impl FrameSink for DummySink {
        fn send_binary(&self, _bytes: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn send_text(&self, _text: &str) -> std::io::Result<()> {
            Ok(())
        }
        fn close(&self) {}
    }
}
