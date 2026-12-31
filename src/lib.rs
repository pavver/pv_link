//! # pv_link
//!
//! Byte transport between devices, clients and servers, over the sans-IO core `pv_link_core`.
//! It knows nothing about protocol types: requests, responses and events are opaque `Vec<u8>`.
//!
//! ```text
//! WebSocket (tokio-tungstenite / gloo-net)
//!   → "NAME VERSION" / PROTOCOL_ACCEPTED
//!   → Noise_XX_25519_ChaChaPoly_BLAKE2b (persistent device key, pinned server key)
//!   → Auth (known device key, or login + password once)
//!   → chunks: 8-byte header + ≤ chunk_size payload, one chunk per WS message
//!   → WFQ over chunks (RealTime 8 / Normal 4 / Stream 2 / Bulk 1), control frames first
//! ```
//!
//! ## Feature flags
//!
//! | Feature          | Default | Description                                         |
//! |------------------|---------|-----------------------------------------------------|
//! | `ws`             | ✓       | WebSocket client (native and wasm32); implies `crypto` |
//! | `crypto`         | ✓       | Noise XX, keys, fingerprints, key stores            |
//! | `server`         |         | Server side `accept` (native only)                  |
//! | `blocking`       |         | Blocking client (`std::net`) and pushed-frame server (native only) |
//! | `insecure-plain` |         | Unencrypted channel for tests only                  |
//!
//! ## Client
//!
//! ```ignore
//! let config = ClientConfig::new("MY_APP", PROTOCOL_VERSION)?;
//! let client = TransportClient::new(config, Arc::new(MyAuth), Arc::new(FileKeyStore::new(dir)));
//! client.set_profile(profile)?;
//! client.network_changed(NetworkHint::Wifi { ssid: Some("Home".into()) });
//! let response = client.request(bytes, Priority::Normal).await?;
//! ```
//!
//! ## Server
//!
//! ```ignore
//! let conn = pv_link::server::accept(ws, config, auth).await?;
//! while let Some(Incoming::Request { id, payload, .. }) = conn.incoming.recv().await {
//!     conn.handle.respond(id, handle(payload).await).await?;
//! }
//! ```

pub mod auth;
pub mod error;
pub use pv_link_core::frame;
pub mod runtime;

#[cfg(feature = "crypto")]
pub mod crypto;

#[cfg(any(feature = "ws", all(feature = "blocking", not(target_arch = "wasm32"))))]
mod connection;
#[cfg(feature = "ws")]
mod link;

#[cfg(feature = "ws")]
pub mod client;

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub mod server;

#[cfg(all(feature = "blocking", not(target_arch = "wasm32")))]
pub mod blocking;

pub use auth::{AuthDecision, ClientAuth, NoAuth};
pub use error::TransportError;
pub use frame::{CloseReason, MAX_LINK_MESSAGE, Priority};

#[cfg(feature = "crypto")]
pub use auth::{AcceptAll, ServerAuth};
#[cfg(all(feature = "crypto", not(target_arch = "wasm32")))]
pub use crypto::FileKeyStore;
#[cfg(feature = "crypto")]
pub use crypto::{KeyStore, Keypair, MemoryKeyStore, PublicKey, fingerprint};

#[cfg(feature = "ws")]
pub use client::{
    ClientConfig, ConnectionEvent, ConnectionEventReceiver, Endpoint, EndpointId, EndpointKind,
    EndpointKindTag, EventReceiver, IncomingRequestReceiver, NetworkHint, Responder, ServerProfile,
    TransportClient, TransportState,
};
#[cfg(feature = "ws")]
pub use connection::ResponseStream;
#[cfg(any(feature = "ws", all(feature = "blocking", not(target_arch = "wasm32"))))]
pub use connection::{CloseInfo, ConnectionId, ConnectionLimits, Incoming};
/// The `Stream` an upload body (`request_with_body`) is given as, with `stream::iter` to make
/// one from a list: callers need no `futures` crate of their own.
#[cfg(feature = "ws")]
pub use futures_util::stream;

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server::{ConnectionHandle, IncomingReceiver, ServerConfig, ServerConnection, accept};

#[cfg(all(feature = "blocking", not(target_arch = "wasm32")))]
pub use blocking::{
    AuthStep, BlockingAcceptAuth, BlockingAuth, BlockingConfig, BlockingConnection,
    BlockingResponder, DialedLink, FrameFeeder, FrameSink, Hub, HubConfig, HubCtx, HubHandle,
    HubHandler, LinkCloser,
};
