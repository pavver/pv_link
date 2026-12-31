//! Hub configuration, synchronous auth hook, and step-driven `ServerSetup` state machine.

use super::pushed::{Dial, FramePop, FrameSink, HubInboxState, send_sink_message};
use super::setup::{BlockingAuth, finish_setup_step};
use crate::auth::{AcceptAll, AuthDecision, NoAuth};
use crate::connection::setup::{finish_server_step, validate_protocol};
use crate::connection::{ConnectionId, ConnectionLimits};
use crate::crypto::{Keypair, PublicKey};
use crate::error::TransportError;
use pv_link_core::ids::Role;
use pv_link_core::link::LinkMessage;
use pv_link_core::setup::{ClientNext, ClientSetup, Established, ServerNext, ServerSetup};
use std::time::{Duration, Instant};

/// Which authentication message the client sent during blocking server setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStep {
    /// Initial hello payload immediately after Noise XX.
    Hello,
    /// Credentials sent in reply to [`AuthDecision::CredentialsRequired`].
    Credentials,
}

/// Synchronous server-side authentication hook for [`Hub`](super::Hub).
///
/// Runs on the single [`Hub`](super::Hub) thread and must not block: a slow or blocking
/// implementation stalls handshakes and every active connection on the hub.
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

/// Configuration for [`Hub::start`](super::Hub::start).
#[derive(Debug, Clone)]
pub struct HubConfig {
    /// Expected application protocol name in the version line.
    pub protocol_name: String,
    /// Expected application protocol version in the version line.
    pub protocol_version: String,
    /// Static Noise keypair of this server.
    pub server_key: Keypair,
    /// Framing, queue, flow-control and heartbeat limits.
    pub limits: ConnectionLimits,
    /// Version exchange + Noise XX + authentication + settings timeout, counted from when a
    /// connection's handshake turn starts.
    pub handshake_timeout: Duration,
    /// Maximum total connections held by the hub (established + active handshake + waiting).
    pub max_connections: usize,
    /// Maximum connections waiting in line behind the one active handshake.
    pub max_waiting_handshakes: usize,
    /// Capacity of each connection's bounded frame queue fed by [`FrameFeeder`](super::FrameFeeder).
    pub incoming_frame_capacity: usize,
    /// Stack size of the hub thread in bytes; `None` takes the platform default, which on
    /// ESP-IDF (3 KiB) is too small for the Noise handshake.
    pub thread_stack: Option<usize>,
}

impl HubConfig {
    /// Create a validated hub configuration with default limits and timeouts.
    pub fn new(
        protocol_name: impl Into<String>,
        protocol_version: impl Into<String>,
        server_key: Keypair,
    ) -> Result<Self, TransportError> {
        let config = Self {
            protocol_name: protocol_name.into(),
            protocol_version: protocol_version.into(),
            server_key,
            limits: ConnectionLimits::default(),
            handshake_timeout: Duration::from_secs(10),
            max_connections: 4,
            max_waiting_handshakes: 4,
            incoming_frame_capacity: 64,
            thread_stack: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// Check protocol strings, limits, connection cap and incoming frame queue capacity.
    pub fn validate(&self) -> Result<(), TransportError> {
        validate_protocol(&self.protocol_name, &self.protocol_version)?;
        self.limits.validate()?;
        if self.max_connections == 0 {
            return Err(TransportError::InvalidConfig(
                "max_connections must be positive".into(),
            ));
        }
        if self.incoming_frame_capacity == 0 {
            return Err(TransportError::InvalidConfig(
                "incoming_frame_capacity must be positive".into(),
            ));
        }
        Ok(())
    }
}

/// Outcome of advancing [`ActiveHandshake`] without blocking.
pub(super) enum HandshakeProgress {
    /// Handshake needs another frame from the peer before continuing.
    Waiting,
    /// Handshake succeeded; caller takes the established channel.
    Done(Established),
    /// Handshake failed or timed out.
    Failed(TransportError),
}

/// The setup an [`ActiveHandshake`] drives: answering a peer that connected to us, or leading
/// one we dialed with [`Hub::dial`](super::Hub::dial).
enum Setup<'k> {
    Accepted {
        setup: ServerSetup<'k>,
        peer: Option<PublicKey>,
    },
    Dialed {
        setup: ClientSetup<'k>,
        auth: Box<dyn BlockingAuth + Send>,
    },
}

/// One in-flight setup driven non-blockingly by the hub loop.
pub(super) struct ActiveHandshake<'k> {
    pub(super) id: ConnectionId,
    pub(super) sink: Box<dyn FrameSink>,
    setup: Setup<'k>,
    pub(super) deadline: Instant,
}

impl<'k> ActiveHandshake<'k> {
    /// Start the setup of connection `id`: as the dialer when `dial` is given, else as acceptor.
    pub(super) fn new(
        id: ConnectionId,
        sink: Box<dyn FrameSink>,
        dial: Option<Dial>,
        config: &'k HubConfig,
        deadline: Instant,
    ) -> Self {
        let setup = match dial {
            None => Setup::Accepted {
                setup: ServerSetup::new(
                    &config.protocol_name,
                    &config.protocol_version,
                    &config.server_key,
                    config.limits.to_limits(),
                ),
                peer: None,
            },
            Some(dial) => Setup::Dialed {
                setup: ClientSetup::new(
                    &config.protocol_name,
                    &config.protocol_version,
                    &config.server_key,
                    dial.pinned_server_key,
                    config.limits.to_limits(),
                ),
                auth: dial.auth,
            },
        };
        Self {
            id,
            sink,
            setup,
            deadline,
        }
    }

    /// Our side of the connection: acceptor of a peer that connected, dialer of one we dialed.
    pub(super) fn role(&self) -> Role {
        match self.setup {
            Setup::Accepted { .. } => Role::Acceptor,
            Setup::Dialed { .. } => Role::Dialer,
        }
    }

    /// Drive the setup until it finishes, fails, or needs a frame not yet queued.
    pub(super) fn advance(
        &mut self,
        inbox: &HubInboxState,
        auth: &mut dyn BlockingAcceptAuth,
        now: Instant,
    ) -> HandshakeProgress {
        loop {
            if let Some(progress) = self.step(inbox, auth, now) {
                return progress;
            }
        }
    }

    /// One step of the setup: `None` to take the next one at once.
    fn step(
        &mut self,
        inbox: &HubInboxState,
        auth: &mut dyn BlockingAcceptAuth,
        now: Instant,
    ) -> Option<HandshakeProgress> {
        let step = match &mut self.setup {
            Setup::Accepted { setup, peer } => accepted_step(setup, peer, &*self.sink, auth),
            Setup::Dialed { setup, auth } => dialed_step(setup, &mut **auth, &*self.sink),
        };
        match step {
            Ok(Step::Again) => None,
            Ok(Step::Done(done)) => Some(HandshakeProgress::Done(done)),
            Ok(Step::Receive) => match self.receive(inbox, now) {
                Ok(true) => None,
                Ok(false) => Some(HandshakeProgress::Waiting),
                Err(err) => Some(HandshakeProgress::Failed(err)),
            },
            Err(err) => Some(HandshakeProgress::Failed(err)),
        }
    }

    /// Hand the next queued frame to the setup: `Ok(false)` when none has arrived yet.
    fn receive(&mut self, inbox: &HubInboxState, now: Instant) -> Result<bool, TransportError> {
        match inbox.pop_frame(self.id) {
            FramePop::Frame(msg) => self.on_message(msg).map(|()| true),
            FramePop::Disconnected => Err(TransportError::ConnectionLost),
            FramePop::Empty if now >= self.deadline => Err(TransportError::HandshakeFailed(
                "handshake timed out".into(),
            )),
            FramePop::Empty => Ok(false),
        }
    }

    fn on_message(&mut self, msg: LinkMessage) -> Result<(), TransportError> {
        match &mut self.setup {
            Setup::Accepted { setup, peer } => finish_server_step(setup.on_message(msg), *peer),
            Setup::Dialed { setup, auth } => finish_setup_step(setup.on_message(msg), &mut **auth),
        }
    }
}

/// What one setup step asks of [`ActiveHandshake::advance`].
enum Step {
    Again,
    Receive,
    Done(Established),
}

fn accepted_step(
    setup: &mut ServerSetup<'_>,
    peer: &mut Option<PublicKey>,
    sink: &dyn FrameSink,
    auth: &mut dyn BlockingAcceptAuth,
) -> Result<Step, TransportError> {
    let step = match setup.next_step() {
        Ok(ServerNext::Send(msg)) => {
            send_sink_message(sink, msg)?;
            return Ok(Step::Again);
        }
        Ok(ServerNext::Receive) => return Ok(Step::Receive),
        Ok(ServerNext::Hello { peer_key, payload }) => {
            *peer = Some(peer_key);
            setup.decide(auth.authenticate(&peer_key, AuthStep::Hello, &payload))
        }
        Ok(ServerNext::Credentials { peer_key, payload }) => {
            setup.decide(auth.authenticate(&peer_key, AuthStep::Credentials, &payload))
        }
        Ok(ServerNext::Done(done)) => return Ok(Step::Done(done)),
        Err(error) => Err(error),
    };
    finish_server_step(step, *peer).map(|()| Step::Again)
}

fn dialed_step(
    setup: &mut ClientSetup<'_>,
    auth: &mut dyn BlockingAuth,
    sink: &dyn FrameSink,
) -> Result<Step, TransportError> {
    let step = match setup.next_step() {
        Ok(ClientNext::Send(msg)) => {
            send_sink_message(sink, msg)?;
            return Ok(Step::Again);
        }
        Ok(ClientNext::Receive) => return Ok(Step::Receive),
        Ok(ClientNext::Hello) => setup.hello(&auth.hello()),
        Ok(ClientNext::Credentials) => setup.credentials(auth.credentials().as_deref()),
        Ok(ClientNext::Done(done)) => {
            auth.on_accepted(&done.payload);
            return Ok(Step::Done(done));
        }
        Err(error) => Err(error),
    };
    finish_setup_step(step, auth).map(|()| Step::Again)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocking::pushed::{FrameFeeder, WaitingConn};
    use parking_lot::Mutex;
    use pv_link_core::link::LinkMessage;
    use pv_link_core::setup::{ClientNext, ClientSetup};
    use std::collections::VecDeque;
    use std::sync::Arc;

    struct VecSink {
        out: Arc<Mutex<VecDeque<LinkMessage>>>,
    }

    impl FrameSink for VecSink {
        fn send_binary(&self, bytes: &[u8]) -> std::io::Result<()> {
            self.out
                .lock()
                .push_back(LinkMessage::Binary(bytes.to_vec()));
            Ok(())
        }

        fn send_text(&self, text: &str) -> std::io::Result<()> {
            self.out
                .lock()
                .push_back(LinkMessage::Text(text.to_string()));
            Ok(())
        }

        fn close(&self) {}
    }

    #[test]
    fn hub_config_validates_protocol_limits_and_capacities() -> Result<(), TransportError> {
        let key = Keypair::generate()?;
        assert!(matches!(
            HubConfig::new("BAD NAME", "1", key.clone()),
            Err(TransportError::InvalidConfig(_))
        ));
        let mut cfg = HubConfig::new("APP", "1", key)?;
        cfg.max_connections = 0;
        assert!(matches!(
            cfg.validate(),
            Err(TransportError::InvalidConfig(_))
        ));
        cfg.max_connections = 2;
        cfg.incoming_frame_capacity = 0;
        assert!(matches!(
            cfg.validate(),
            Err(TransportError::InvalidConfig(_))
        ));
        Ok(())
    }

    #[test]
    fn active_handshake_supports_credentials_challenge_and_timeout() -> Result<(), TransportError> {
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

        let server_key = Keypair::generate()?;
        let client_key = Keypair::generate()?;
        let cfg = HubConfig::new("APP", "1", server_key.clone())?;
        let inbox = HubInboxState::new(4, 2, 16);
        let to_client = Arc::new(Mutex::new(VecDeque::new()));
        let feeder: FrameFeeder = inbox.accept(Box::new(VecSink {
            out: Arc::clone(&to_client),
        }))?;
        let mut accepted = VecDeque::<WaitingConn>::new();
        inbox.drain_accepted(&mut accepted);
        let waiting = accepted.pop_front().expect("accepted");

        let mut server = ActiveHandshake::new(
            waiting.id,
            waiting.sink,
            None,
            &cfg,
            Instant::now() + Duration::from_secs(5),
        );
        let mut client = ClientSetup::new(
            "APP",
            "1",
            &client_key,
            Some(server_key.public),
            cfg.limits.to_limits(),
        );
        let mut auth = RequirePin;
        let mut client_done = None;
        let mut server_done = None;

        while client_done.is_none() || server_done.is_none() {
            if client_done.is_none() {
                match client.next_step().expect("client step") {
                    ClientNext::Send(LinkMessage::Text(t)) => feeder.feed_text(t)?,
                    ClientNext::Send(LinkMessage::Binary(b)) => feeder.feed(b)?,
                    ClientNext::Receive => {
                        if let Some(msg) = to_client.lock().pop_front() {
                            client.on_message(msg).expect("client on_message");
                        }
                    }
                    ClientNext::Hello => client.hello(&[]).expect("client hello"),
                    ClientNext::Credentials => {
                        client.credentials(Some(b"secret")).expect("client creds")
                    }
                    ClientNext::Done(est) => client_done = Some(est),
                }
            }
            if server_done.is_none() {
                match server.advance(&inbox, &mut auth, Instant::now()) {
                    HandshakeProgress::Waiting => {}
                    HandshakeProgress::Done(est) => server_done = Some(est),
                    HandshakeProgress::Failed(e) => return Err(e),
                }
            }
        }

        assert_eq!(client_done.expect("client").payload, b"welcome");
        assert_eq!(server_done.expect("server").peer_key, client_key.public);

        // Silent handshake past its deadline fails with HandshakeFailed.
        let silent_out = Arc::new(Mutex::new(VecDeque::new()));
        let _silent_feeder = inbox.accept(Box::new(VecSink { out: silent_out }))?;
        inbox.drain_accepted(&mut accepted);
        let w = accepted.pop_front().expect("silent");
        let past = Instant::now() - Duration::from_millis(1);
        let mut silent = ActiveHandshake::new(w.id, w.sink, None, &cfg, past);
        assert!(matches!(
            silent.advance(&inbox, &mut NoAuth, Instant::now()),
            HandshakeProgress::Failed(TransportError::HandshakeFailed(_))
        ));
        Ok(())
    }
}
