//! Authentication hooks.
//!
//! After the Noise handshake both sides know each other's static key.
//! A known device key is accepted without a password; an unknown key requires
//! credentials once, after which the server binds the key to the user.
//!
//! ```text
//! client -> Auth(Hello, ClientAuth::hello())
//! server -> Auth(ServerAuth::on_hello(peer_key, ..))   Accepted | CredentialsRequired | Rejected
//!   if CredentialsRequired:
//!     client -> Auth(Credentials, ClientAuth::credentials())   (None -> Unauthorized)
//!     server -> Auth(ServerAuth::on_credentials(..))           Accepted | Rejected
//! ```
//!
//! Payloads are opaque bytes; the protocol layer defines their format.

use crate::runtime::MaybeSendSync;
use async_trait::async_trait;

#[cfg(feature = "crypto")]
use crate::crypto::PublicKey;

/// Client side authentication data provider.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait ClientAuth: MaybeSendSync {
    /// First message after the handshake (e.g. device name, platform).
    async fn hello(&self) -> Vec<u8>;

    /// Login and password for an unknown device key.
    ///
    /// Must not wait for user input: the server closes the handshake after
    /// `handshake_timeout`. Return `None` when no credentials are available;
    /// the client then enters `Unauthorized` until `provide_credentials()` is called.
    /// The password must not be stored after `on_accepted`.
    async fn credentials(&self) -> Option<Vec<u8>>;

    /// The server accepted the device; `payload` comes from `AuthDecision::Accepted`.
    async fn on_accepted(&self, payload: &[u8]);

    /// The server rejected the device or the credentials.
    async fn on_rejected(&self, reason: &[u8]);
}

pub use pv_link_core::setup::AuthDecision;

/// Server side authentication hook.
///
/// Rate limiting of password attempts (per IP / per device) is the implementor's responsibility.
#[cfg(feature = "crypto")]
#[async_trait]
pub trait ServerAuth: Send + Sync {
    async fn on_hello(&self, peer_key: &PublicKey, hello: &[u8]) -> AuthDecision;
    async fn on_credentials(&self, peer_key: &PublicKey, credentials: &[u8]) -> AuthDecision;
}

/// Client hook for servers that accept every device key.
pub struct NoAuth;

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl ClientAuth for NoAuth {
    async fn hello(&self) -> Vec<u8> {
        Vec::new()
    }

    async fn credentials(&self) -> Option<Vec<u8>> {
        None
    }

    async fn on_accepted(&self, _payload: &[u8]) {}

    async fn on_rejected(&self, _reason: &[u8]) {}
}

/// Server hook accepting every device key (tests, services without users).
pub struct AcceptAll;

#[cfg(feature = "crypto")]
#[async_trait]
impl ServerAuth for AcceptAll {
    async fn on_hello(&self, _peer_key: &PublicKey, _hello: &[u8]) -> AuthDecision {
        AuthDecision::Accepted {
            payload: Vec::new(),
        }
    }

    async fn on_credentials(&self, _peer_key: &PublicKey, _credentials: &[u8]) -> AuthDecision {
        AuthDecision::Accepted {
            payload: Vec::new(),
        }
    }
}
