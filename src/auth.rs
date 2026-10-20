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

/// Client → server message codes (first byte of an `Auth` chunk).
#[cfg(feature = "ws")]
pub(crate) mod client_code {
    pub const HELLO: u8 = 1;
    pub const CREDENTIALS: u8 = 2;
}

/// Server → client message codes (first byte of an `Auth` chunk).
#[cfg(feature = "ws")]
pub(crate) mod server_code {
    pub const ACCEPTED: u8 = 1;
    pub const CREDENTIALS_REQUIRED: u8 = 2;
    pub const REJECTED: u8 = 3;
}

/// Client side authentication data provider.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
// async_trait marks the boxed futures #[must_use].
#[allow(clippy::double_must_use)]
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

/// Decision of the server authentication hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// The device is authenticated; `payload` is delivered to the client and to the server code.
    Accepted { payload: Vec<u8> },
    /// The device key is unknown; login and password are required.
    CredentialsRequired,
    /// Authentication failed.
    Rejected { reason: Vec<u8> },
}

/// Server side authentication hook.
///
/// Rate limiting of password attempts (per IP / per device) is the implementor's responsibility.
#[cfg(feature = "crypto")]
#[async_trait]
#[allow(clippy::double_must_use)]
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
