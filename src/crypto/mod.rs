//! Noise XX and keys from the core, plus device key storage.

mod keystore;

#[cfg(not(target_arch = "wasm32"))]
pub use keystore::FileKeyStore;
pub use keystore::{KeyStore, MemoryKeyStore, load_or_create_device_key};
pub use pv_link_core::crypto::*;
