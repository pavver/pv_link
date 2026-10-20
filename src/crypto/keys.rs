use crate::error::TransportError;
use blake2::{Blake2b512, Digest};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// Length of X25519 keys in bytes.
pub const KEY_LEN: usize = 32;

/// Number of digest bytes shown in a fingerprint (10 bytes = 16 base32 characters).
const FINGERPRINT_BYTES: usize = 10;

/// Static X25519 public key of a device or server.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PublicKey(pub [u8; KEY_LEN]);

impl PublicKey {
    pub fn from_slice(bytes: &[u8]) -> Result<Self, TransportError> {
        let key: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| TransportError::HandshakeFailed("invalid public key length".into()))?;
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Short human-readable form, see [`fingerprint`].
    pub fn fingerprint(&self) -> String {
        fingerprint(self)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.fingerprint())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.fingerprint())
    }
}

/// Static X25519 private key; wiped from memory on drop and never printed.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<[u8; KEY_LEN]>);

impl SecretKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// Static Noise key pair of a device (per server profile) or of a server.
#[derive(Clone, Debug)]
pub struct Keypair {
    pub public: PublicKey,
    pub secret: SecretKey,
}

impl Keypair {
    /// Generate a fresh random key pair.
    pub fn generate() -> Result<Self, TransportError> {
        let params = super::noise::params()?;
        let kp = snow::Builder::new(params)
            .generate_keypair()
            .map_err(|e| TransportError::KeyStore(format!("key generation failed: {e}")))?;
        let secret = Zeroizing::new(kp.private);
        let secret: [u8; KEY_LEN] = secret
            .as_slice()
            .try_into()
            .map_err(|_| TransportError::KeyStore("unexpected private key length".into()))?;
        Ok(Self {
            public: PublicKey::from_slice(&kp.public)?,
            secret: SecretKey::from_bytes(secret),
        })
    }

    /// Restore a key pair from stored bytes.
    pub fn from_parts(secret: [u8; KEY_LEN], public: [u8; KEY_LEN]) -> Self {
        Self {
            public: PublicKey(public),
            secret: SecretKey::from_bytes(secret),
        }
    }

    /// Serialize as `secret || public` (64 bytes) inside a zeroizing buffer.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(KEY_LEN * 2));
        out.extend_from_slice(self.secret.as_bytes());
        out.extend_from_slice(self.public.as_bytes());
        out
    }

    /// Parse the format produced by [`Keypair::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TransportError> {
        if bytes.len() != KEY_LEN * 2 {
            return Err(TransportError::KeyStore("invalid key file length".into()));
        }
        let (secret, public) = bytes.split_at(KEY_LEN);
        let secret: [u8; KEY_LEN] = secret
            .try_into()
            .map_err(|_| TransportError::KeyStore("invalid secret key".into()))?;
        let public: [u8; KEY_LEN] = public
            .try_into()
            .map_err(|_| TransportError::KeyStore("invalid public key".into()))?;
        Ok(Self::from_parts(secret, public))
    }
}

/// Short representation of a public key for humans:
/// first 10 bytes of BLAKE2b-512, base32 (RFC 4648), groups of 4 characters.
///
/// Example: `MZXW-6YTB-OI3D-QMRT`.
pub fn fingerprint(key: &PublicKey) -> String {
    let digest = Blake2b512::digest(key.as_bytes());
    let encoded = base32(&digest[..FINGERPRINT_BYTES]);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 4);
    for (i, c) in encoded.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// RFC 4648 base32 without padding.
fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 0x1f) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(
            ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize],
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_vectors() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"fo"), "MZXQ");
        assert_eq!(base32(b"foo"), "MZXW6");
        assert_eq!(base32(b"foob"), "MZXW6YQ");
        assert_eq!(base32(b"fooba"), "MZXW6YTB");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn fingerprint_is_stable_and_grouped() {
        let key = PublicKey([7u8; KEY_LEN]);
        let fp = fingerprint(&key);
        assert_eq!(fp.len(), 19);
        assert_eq!(fp.split('-').count(), 4);
        assert!(fp.split('-').all(|g| g.len() == 4));
        assert_eq!(fp, fingerprint(&key));
        assert_ne!(fp, fingerprint(&PublicKey([8u8; KEY_LEN])));
    }

    #[test]
    fn keypair_bytes_round_trip() -> Result<(), TransportError> {
        let kp = Keypair::generate()?;
        let restored = Keypair::from_bytes(&kp.to_bytes())?;
        assert_eq!(restored.public, kp.public);
        assert_eq!(restored.secret.as_bytes(), kp.secret.as_bytes());
        assert!(!format!("{:?}", kp).contains(&format!("{:?}", kp.secret.as_bytes())));
        Ok(())
    }
}
