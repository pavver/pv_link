//! Client: server profile, endpoint selection, seamless switching, requests and events.

pub mod backoff;
mod config;
mod conn;
mod cycle;
mod dial;
mod events;
mod policy;
mod profile;
mod state;
mod supervisor;

pub use crate::connection::{Incoming, ResponseStream};
pub use backoff::{BackoffStrategy, ConstantBackoff, ExponentialBackoff, LinearBackoff};
pub use config::ClientConfig;
pub use conn::{IncomingRequestReceiver, Responder};
pub use events::{ConnectionEventReceiver, EventReceiver};
pub use profile::{
    Endpoint, EndpointId, EndpointKind, EndpointKindTag, NetworkHint, ServerProfile,
};
pub use state::{ConnectionEvent, TransportState};

use crate::auth::ClientAuth;
use crate::crypto::KeyStore;
use crate::error::TransportError;
use crate::frame::Priority;
use crate::runtime::{Duration, Instant, MaybeArc, MaybeSend, sleep, spawn_detached, timeout};
use conn::{ClientConn, RequestSlot};
use events::{ConnectionHub, EventHub};
use futures_util::Stream;
use parking_lot::Mutex;
use policy::wait_for;
use std::future::pending;
use std::sync::Arc;
use supervisor::{Command, Supervisor};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

/// State shared between the public handle, the supervisor and request futures.
pub(crate) struct Shared {
    pub(crate) config: ClientConfig,
    pub(crate) auth: Arc<dyn ClientAuth>,
    pub(crate) keys: Arc<dyn KeyStore>,
    state: watch::Sender<TransportState>,
    pub(crate) active: watch::Sender<Option<Arc<ClientConn>>>,
    offline_since: Mutex<Option<Instant>>,
    pub(crate) events: Arc<EventHub>,
    pub(crate) requests: RequestSlot,
    pub(crate) conn_events: ConnectionHub,
    pub(crate) shutdown: CancellationToken,
}

impl Shared {
    pub(crate) fn set_state(&self, state: TransportState) {
        {
            let mut since = self.offline_since.lock();
            if state == TransportState::Offline {
                since.get_or_insert_with(Instant::now);
            } else {
                *since = None;
            }
        }
        self.state.send_if_modified(|current| {
            if *current == state {
                false
            } else {
                *current = state;
                true
            }
        });
    }

    /// Wait for an open active connection, failing fast in terminal / long offline states.
    async fn active_conn(&self) -> Result<Arc<ClientConn>, TransportError> {
        let mut active_rx = self.active.subscribe();
        let mut state_rx = self.state.subscribe();
        loop {
            if self.shutdown.is_cancelled() {
                return Err(TransportError::Shutdown);
            }
            if let Some(conn) = active_rx.borrow_and_update().clone()
                && conn.is_open()
            {
                return Ok(conn);
            }
            // Offline without a recorded start has just begun.
            let offline_for = self
                .offline_since
                .lock()
                .map_or(Duration::ZERO, |s| s.elapsed());
            let offline_left = wait_for(
                &state_rx.borrow_and_update(),
                offline_for,
                self.config.offline_grace,
            )?;
            let grace = async {
                match offline_left {
                    Some(left) => sleep(left).await,
                    None => pending().await,
                }
            };
            tokio::select! {
                res = active_rx.changed() => if res.is_err() { return Err(TransportError::Shutdown) },
                res = state_rx.changed() => if res.is_err() { return Err(TransportError::Shutdown) },
                _ = grace => {}
                _ = self.shutdown.cancelled() => return Err(TransportError::Shutdown),
            }
        }
    }
}

/// Client transport: one logical channel to a server over changing connections.
///
/// Dropping the client shuts down all background tasks.
pub struct TransportClient {
    shared: MaybeArc<Shared>,
    commands: mpsc::UnboundedSender<Command>,
}

impl TransportClient {
    /// Create the client and start its background task. Nothing connects until `set_profile`.
    pub fn new(config: ClientConfig, auth: Arc<dyn ClientAuth>, keys: Arc<dyn KeyStore>) -> Self {
        let (state, _) = watch::channel(TransportState::Idle);
        let (active, _) = watch::channel(None);
        let (commands, commands_rx) = mpsc::unbounded_channel();
        let events = Arc::new(EventHub::new(config.event_capacity));
        let shared = MaybeArc::new(Shared {
            config,
            auth,
            keys,
            state,
            active,
            offline_since: Mutex::new(None),
            events,
            requests: Arc::new(Mutex::new(None)),
            conn_events: ConnectionHub::default(),
            shutdown: CancellationToken::new(),
        });
        spawn_detached(Supervisor::new(MaybeArc::clone(&shared), commands_rx).run());
        Self { shared, commands }
    }

    fn command(&self, cmd: Command) {
        if self.commands.send(cmd).is_err() {
            tracing::debug!("transport supervisor is not running");
        }
    }

    /// Replace the server profile. Reconnects unless only the learned server key was added.
    pub fn set_profile(&self, profile: ServerProfile) -> Result<(), TransportError> {
        profile.validate()?;
        self.command(Command::SetProfile(profile));
        Ok(())
    }

    /// Report a network change; resets the backoff and may switch endpoints.
    pub fn network_changed(&self, hint: NetworkHint) {
        self.command(Command::Network(hint));
    }

    /// Pin the connection to one endpoint (`None` restores automatic selection).
    pub fn force_endpoint(&self, id: Option<EndpointId>) {
        self.command(Command::Force(id));
    }

    /// Retry authentication after `Unauthorized` (the `ClientAuth` now has credentials).
    pub fn provide_credentials(&self) {
        self.command(Command::ProvideCredentials);
    }

    /// Skip the current backoff pause (also retries after `VersionMismatch`).
    pub fn reconnect_now(&self) {
        self.command(Command::ReconnectNow);
    }

    /// Send a request and wait for its response.
    ///
    /// Waits for a connection while connecting / reconnecting, bounded by `request_timeout`.
    /// Dropping the future or timing out sends `Cancel` to the server.
    pub async fn request(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<Vec<u8>, TransportError> {
        let shared = &self.shared;
        let call = async move {
            let conn = shared.active_conn().await?;
            conn.request(payload, priority).await
        };
        timeout(shared.config.request_timeout, call)
            .await
            .unwrap_or(Err(TransportError::RequestTimeout))
    }

    /// Send a request with a streamed upload body and wait for its single response.
    ///
    /// Stops pulling from `body` if the server answers early. Dropping the future or timing out
    /// sends `Cancel`.
    pub async fn request_with_body<S>(
        &self,
        payload: Vec<u8>,
        priority: Priority,
        body: S,
    ) -> Result<Vec<u8>, TransportError>
    where
        S: Stream<Item = Vec<u8>> + Unpin + MaybeSend,
    {
        let shared = &self.shared;
        let call = async move {
            let conn = shared.active_conn().await?;
            conn.request_with_body(payload, priority, body).await
        };
        timeout(shared.config.request_timeout, call)
            .await
            .unwrap_or(Err(TransportError::RequestTimeout))
    }

    /// Start a streamed request; the request is sent on the first `next()`.
    /// Dropping the stream sends `Cancel`.
    pub fn request_stream(&self, payload: Vec<u8>, priority: Priority) -> ResponseStream {
        let shared = MaybeArc::clone(&self.shared);
        ResponseStream::new(Box::pin(async move {
            let open = async {
                let conn = shared.active_conn().await?;
                conn.peer
                    .open_stream(payload, priority, shared.config.event_capacity)
                    .await
            };
            timeout(shared.config.request_timeout, open)
                .await
                .map_err(|_elapsed| TransportError::RequestTimeout)?
        }))
    }

    /// Send a fire-and-forget event (waits for a connection like `request`).
    pub async fn send_event(
        &self,
        payload: Vec<u8>,
        priority: Priority,
    ) -> Result<(), TransportError> {
        let shared = &self.shared;
        let call = async move {
            let conn = shared.active_conn().await?;
            conn.send_event(payload, priority).await
        };
        timeout(shared.config.request_timeout, call)
            .await
            .unwrap_or(Err(TransportError::RequestTimeout))
    }

    /// Server events from every connection, in arrival order.
    pub fn incoming_events(&self) -> EventReceiver {
        self.shared.events.subscribe()
    }

    /// Incoming server requests (and their upload bodies / cancellations), each paired with a
    /// [`Responder`] bound to the connection it arrived on.
    pub fn incoming_requests(&self) -> IncomingRequestReceiver {
        let (tx, rx) = mpsc::channel(self.shared.config.event_capacity.max(1));
        *self.shared.requests.lock() = Some(tx);
        IncomingRequestReceiver::new(rx)
    }

    pub fn state(&self) -> watch::Receiver<TransportState> {
        self.shared.state.subscribe()
    }

    pub fn current_state(&self) -> TransportState {
        self.shared.state.borrow().clone()
    }

    pub fn connection_events(&self) -> ConnectionEventReceiver {
        self.shared.conn_events.subscribe()
    }

    /// Stop the background task and close the connection.
    pub fn shutdown(&self) {
        self.shared.shutdown.cancel();
    }
}

impl Drop for TransportClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}
