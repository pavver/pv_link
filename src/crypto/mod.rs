//! Noise XX, static keys, fingerprints and device key storage.

mod keys;
mod keystore;
mod noise;

pub use keys::{KEY_LEN, Keypair, PublicKey, SecretKey, fingerprint};
#[cfg(not(target_arch = "wasm32"))]
pub use keystore::FileKeyStore;
pub use keystore::{KeyStore, MemoryKeyStore, load_or_create_device_key};
pub use noise::{NOISE_PATTERN, NoiseHandshake, NoiseReceiver, NoiseSender, TAG_LEN};
