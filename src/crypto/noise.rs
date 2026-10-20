use super::keys::{Keypair, PublicKey};
use crate::error::TransportError;
use snow::{HandshakeState, StatelessTransportState, params::NoiseParams};
use std::sync::Arc;

/// Noise pattern used by all NotifiApp connections.
pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2b";

/// AEAD tag length.
pub const TAG_LEN: usize = 16;

/// Maximum Noise message length.
pub const MAX_NOISE_MESSAGE: usize = 65535;

pub(crate) fn params() -> Result<NoiseParams, TransportError> {
    NOISE_PATTERN
        .parse()
        .map_err(|e: snow::Error| TransportError::HandshakeFailed(format!("noise params: {e}")))
}

fn hs_err(e: snow::Error) -> TransportError {
    TransportError::HandshakeFailed(format!("noise: {e}"))
}

/// Noise XX handshake in progress.
pub struct NoiseHandshake {
    state: Box<HandshakeState>,
}

impl NoiseHandshake {
    /// Client side (`-> e`, `<- e, ee, s, es`, `-> s, se`).
    pub fn initiator(local: &Keypair) -> Result<Self, TransportError> {
        let state = snow::Builder::new(params()?)
            .local_private_key(local.secret.as_bytes())
            .map_err(hs_err)?
            .build_initiator()
            .map_err(hs_err)?;
        Ok(Self {
            state: Box::new(state),
        })
    }

    /// Server side.
    pub fn responder(local: &Keypair) -> Result<Self, TransportError> {
        let state = snow::Builder::new(params()?)
            .local_private_key(local.secret.as_bytes())
            .map_err(hs_err)?
            .build_responder()
            .map_err(hs_err)?;
        Ok(Self {
            state: Box::new(state),
        })
    }

    /// Produce the next handshake message.
    pub fn write(&mut self) -> Result<Vec<u8>, TransportError> {
        let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
        let len = self.state.write_message(&[], &mut buf).map_err(hs_err)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Consume the next handshake message from the peer.
    pub fn read(&mut self, message: &[u8]) -> Result<(), TransportError> {
        let mut buf = vec![0u8; MAX_NOISE_MESSAGE];
        self.state.read_message(message, &mut buf).map_err(hs_err)?;
        Ok(())
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Static key of the peer (known after the second message on the client,
    /// after the third on the server).
    pub fn remote_static(&self) -> Option<PublicKey> {
        self.state
            .get_remote_static()
            .and_then(|k| PublicKey::from_slice(k).ok())
    }

    /// Switch to transport mode, producing independent send / receive halves.
    pub fn into_transport(self) -> Result<(NoiseSender, NoiseReceiver), TransportError> {
        if !self.state.is_handshake_finished() {
            return Err(TransportError::HandshakeFailed(
                "noise handshake not finished".into(),
            ));
        }
        let state = Arc::new(self.state.into_stateless_transport_mode().map_err(hs_err)?);
        Ok((
            NoiseSender {
                state: Arc::clone(&state),
                nonce: 0,
            },
            NoiseReceiver { state, nonce: 0 },
        ))
    }
}

/// Encrypting half (owned by the writer task).
pub struct NoiseSender {
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

impl NoiseSender {
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut out = vec![0u8; plaintext.len() + TAG_LEN];
        let len = self
            .state
            .write_message(self.nonce, plaintext, &mut out)
            .map_err(|e| TransportError::Protocol(format!("noise encrypt: {e}")))?;
        self.nonce = self.nonce.wrapping_add(1);
        out.truncate(len);
        Ok(out)
    }
}

/// Decrypting half (owned by the reader task).
pub struct NoiseReceiver {
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

impl NoiseReceiver {
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut out = vec![0u8; ciphertext.len()];
        let len = self
            .state
            .read_message(self.nonce, ciphertext, &mut out)
            .map_err(|e| TransportError::Protocol(format!("noise decrypt: {e}")))?;
        self.nonce = self.nonce.wrapping_add(1);
        out.truncate(len);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xx_handshake_exchanges_static_keys() -> Result<(), TransportError> {
        let client_keys = Keypair::generate()?;
        let server_keys = Keypair::generate()?;
        let mut client = NoiseHandshake::initiator(&client_keys)?;
        let mut server = NoiseHandshake::responder(&server_keys)?;

        server.read(&client.write()?)?;
        client.read(&server.write()?)?;
        assert_eq!(client.remote_static(), Some(server_keys.public));
        server.read(&client.write()?)?;
        assert_eq!(server.remote_static(), Some(client_keys.public));

        let (mut c_tx, mut c_rx) = client.into_transport()?;
        let (mut s_tx, mut s_rx) = server.into_transport()?;
        for i in 0..3u8 {
            let sealed = c_tx.encrypt(&[i; 10])?;
            assert_eq!(s_rx.decrypt(&sealed)?, vec![i; 10]);
            let sealed = s_tx.encrypt(&[i; 20])?;
            assert_eq!(c_rx.decrypt(&sealed)?, vec![i; 20]);
        }
        Ok(())
    }

    #[test]
    fn tampered_message_fails() -> Result<(), TransportError> {
        let mut client = NoiseHandshake::initiator(&Keypair::generate()?)?;
        let mut server = NoiseHandshake::responder(&Keypair::generate()?)?;
        server.read(&client.write()?)?;
        client.read(&server.write()?)?;
        server.read(&client.write()?)?;
        let (mut c_tx, _) = client.into_transport()?;
        let (_, mut s_rx) = server.into_transport()?;
        let mut sealed = c_tx.encrypt(b"secret")?;
        sealed[0] ^= 1;
        assert!(s_rx.decrypt(&sealed).is_err());
        Ok(())
    }
}
