//! Configuration, synchronous authentication hook, and blocking client setup loop.

use super::url::parse_ws_url;
use super::ws::WsStream;
use crate::connection::ConnectionLimits;
use crate::connection::setup::validate_protocol;
use crate::crypto::{Keypair, PublicKey};
use crate::error::TransportError;
use pv_link_core::setup::{ClientNext, ClientSetup, Established, SetupError};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// Configuration for [`BlockingConnection::connect`](super::BlockingConnection::connect).
#[derive(Debug, Clone)]
pub struct BlockingConfig {
    /// Plain `ws://host[:port][/path]` endpoint URL.
    pub url: String,
    /// Application protocol name sent in the version line.
    pub protocol_name: String,
    /// Application protocol version sent in the version line.
    pub protocol_version: String,
    /// Expected server static key; `None` accepts any key (TOFU).
    pub pinned_server_key: Option<PublicKey>,
    /// Framing, queue, flow-control and heartbeat limits.
    pub limits: ConnectionLimits,
    /// TCP connect and WebSocket upgrade timeout.
    pub connect_timeout: Duration,
    /// Version exchange + Noise XX + authentication + settings timeout.
    pub handshake_timeout: Duration,
    /// Stack size of the connection's thread in bytes; `None` takes the platform default, which on
    /// ESP-IDF (3 KiB) is too small for the Noise handshake.
    pub thread_stack: Option<usize>,
}

impl BlockingConfig {
    /// Create a validated configuration with default limits and timeouts.
    pub fn new(
        url: impl Into<String>,
        protocol_name: impl Into<String>,
        protocol_version: impl Into<String>,
    ) -> Result<Self, TransportError> {
        let config = Self {
            url: url.into(),
            protocol_name: protocol_name.into(),
            protocol_version: protocol_version.into(),
            pinned_server_key: None,
            limits: ConnectionLimits::default(),
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
            thread_stack: None,
        };
        config.validate()?;
        Ok(config)
    }

    /// Check URL, protocol strings and limits; call again after changing fields.
    pub fn validate(&self) -> Result<(), TransportError> {
        parse_ws_url(&self.url)?;
        validate_protocol(&self.protocol_name, &self.protocol_version)?;
        self.limits.validate()
    }
}

/// Synchronous authentication hook for [`BlockingConnection::connect`](super::BlockingConnection::connect).
pub trait BlockingAuth {
    /// First message after the Noise handshake (e.g. device identity or MAC).
    fn hello(&mut self) -> Vec<u8> {
        Vec::new()
    }

    /// Credentials for an unknown device key; `None` fails setup with `Unauthorized`.
    fn credentials(&mut self) -> Option<Vec<u8>> {
        None
    }

    /// Called when the server accepts the device with `AuthDecision::Accepted.payload`.
    fn on_accepted(&mut self, _payload: &[u8]) {}

    /// Called when the server rejects the device or its credentials.
    fn on_rejected(&mut self, _reason: &[u8]) {}
}

impl BlockingAuth for crate::auth::NoAuth {}

impl<T: BlockingAuth + ?Sized> BlockingAuth for &mut T {
    fn hello(&mut self) -> Vec<u8> {
        (**self).hello()
    }

    fn credentials(&mut self) -> Option<Vec<u8>> {
        (**self).credentials()
    }

    fn on_accepted(&mut self, payload: &[u8]) {
        (**self).on_accepted(payload);
    }

    fn on_rejected(&mut self, reason: &[u8]) {
        (**self).on_rejected(reason);
    }
}

/// Dial the TCP/WebSocket endpoint and run the full blocking `ClientSetup` handshake.
pub(crate) fn dial_and_setup(
    config: &BlockingConfig,
    device: &Keypair,
    auth: &mut dyn BlockingAuth,
) -> Result<(WsStream<TcpStream>, Established), TransportError> {
    config.validate()?;
    let url = parse_ws_url(&config.url)?;
    let mut ws = WsStream::connect_tcp(&url, config.connect_timeout, config.handshake_timeout)?;
    let deadline = Instant::now() + config.handshake_timeout;
    match run_setup(&mut ws, device, config, auth, deadline) {
        Ok(established) => Ok((ws, established)),
        Err(err) => {
            ws.close();
            Err(err)
        }
    }
}

/// Drive `ClientSetup` over `ws` until `Established` or `deadline`.
fn run_setup(
    ws: &mut WsStream<TcpStream>,
    device: &Keypair,
    config: &BlockingConfig,
    auth: &mut dyn BlockingAuth,
    deadline: Instant,
) -> Result<Established, TransportError> {
    let mut setup = ClientSetup::new(
        &config.protocol_name,
        &config.protocol_version,
        device,
        config.pinned_server_key,
        config.limits.to_limits(),
    );
    drive_until(deadline, |remaining| {
        drive_setup_step(ws, &mut setup, auth, remaining)
    })
}

fn drive_until<T>(
    deadline: Instant,
    mut step: impl FnMut(Duration) -> Result<Option<T>, TransportError>,
) -> Result<T, TransportError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::HandshakeFailed(
                "handshake timed out".into(),
            ));
        }
        if let Some(done) = step(remaining)? {
            return Ok(done);
        }
    }
}

fn drive_setup_step(
    ws: &mut WsStream<TcpStream>,
    setup: &mut ClientSetup,
    auth: &mut dyn BlockingAuth,
    remaining: Duration,
) -> Result<Option<Established>, TransportError> {
    let step = match setup.next_step() {
        Ok(ClientNext::Send(msg)) => {
            ws.send_message(&msg)?;
            return Ok(None);
        }
        Ok(ClientNext::Receive) => {
            return receive_setup_step(ws, setup, auth, remaining).map(|()| None);
        }
        Ok(ClientNext::Hello) => setup.hello(&auth.hello()),
        Ok(ClientNext::Credentials) => setup.credentials(auth.credentials().as_deref()),
        Ok(ClientNext::Done(done)) => {
            auth.on_accepted(&done.payload);
            return Ok(Some(done));
        }
        Err(error) => Err(error),
    };
    finish_setup_step(step, auth).map(|()| None)
}

fn receive_setup_step(
    ws: &mut WsStream<TcpStream>,
    setup: &mut ClientSetup,
    auth: &mut dyn BlockingAuth,
    remaining: Duration,
) -> Result<(), TransportError> {
    match ws.recv(remaining)? {
        Some(msg) => finish_setup_step(setup.on_message(msg), auth),
        None => Ok(()),
    }
}

pub(super) fn finish_setup_step(
    step: Result<(), SetupError>,
    auth: &mut dyn BlockingAuth,
) -> Result<(), TransportError> {
    if let Err(error) = step {
        if let SetupError::Rejected { reason } = &error {
            auth.on_rejected(reason);
        }
        return Err(error.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_bad_url_and_protocol_strings() {
        assert!(matches!(
            BlockingConfig::new("wss://example.com", "APP", "1"),
            Err(TransportError::InvalidUrl(_))
        ));
        assert!(matches!(
            BlockingConfig::new("ws://example.com", "BAD NAME", "1"),
            Err(TransportError::InvalidConfig(_))
        ));
        assert!(matches!(
            BlockingConfig::new("ws://example.com", "APP", ""),
            Err(TransportError::InvalidConfig(_))
        ));
        assert!(BlockingConfig::new("ws://127.0.0.1:8080/ws", "APP", "1").is_ok());
    }
}
