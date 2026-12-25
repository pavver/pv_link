//! Client: server profile, endpoint selection, seamless switching, requests and events.

pub mod backoff;
mod config;
mod conn;
mod cycle;
mod dial;
mod events;
mod profile;
mod state;
mod supervisor;

pub use backoff::{BackoffStrategy, ConstantBackoff, ExponentialBackoff, LinearBackoff};
pub use config::ClientConfig;
pub use events::{ConnectionEventReceiver, EventReceiver};
pub use profile::{
    Endpoint, EndpointId, EndpointKind, EndpointKindTag, NetworkHint, ServerProfile,
};
pub use state::{ConnectionEvent, TransportState};

use crate::auth::ClientAuth;
use crate::crypto::KeyStore;
use crate::error::TransportError;
use crate::frame::Priority;
use crate::runtime::{Instant, MaybeArc, sleep, spawn_detached, timeout};
use conn::{CancelGuard, ClientConn, StreamEnd};

/// A value handed to a caller that stopped waiting (its receiver is gone) has nowhere to go;
/// that is no error of the transport, so it is only traced.
pub(crate) fn unclaimed<E>(handed: Result<(), E>, what: &'static str) {
    if handed.is_err() {
        tracing::trace!(what, "receiver gone, value dropped");
    }
}
use events::{ConnectionHub, EventHub};
use parking_lot::Mutex;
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
            let mut offline_left = None;
            match &*state_rx.borrow_and_update() {
                TransportState::Unauthorized => return Err(TransportError::Unauthorized),
                TransportState::VersionMismatch { client, server } => {
                    return Err(TransportError::VersionMismatch {
                        client: client.clone(),
                        server: server.clone(),
                    });
                }
                TransportState::ServerKeyMismatch { expected, actual } => {
                    return Err(TransportError::ServerKeyMismatch {
                        expected: expected.clone(),
                        actual: actual.clone(),
                    });
                }
                TransportState::Offline => {
                    let since = (*self.offline_since.lock()).unwrap_or_else(Instant::now);
                    let elapsed = since.elapsed();
                    if elapsed >= self.config.offline_grace {
                        return Err(TransportError::Offline);
                    }
                    offline_left = Some(self.config.offline_grace - elapsed);
                }
                _ => {}
            }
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

    /// Start a streamed request; the request is sent on the first `next()`.
    /// Dropping the stream sends `Cancel`.
    pub fn request_stream(&self, payload: Vec<u8>, priority: Priority) -> ResponseStream {
        ResponseStream {
            shared: MaybeArc::clone(&self.shared),
            start: Some((payload, priority)),
            rx: None,
            end: None,
            guard: None,
            done: false,
        }
    }

    /// Send a fire-and-forget client event (waits for a connection like `request`).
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

/// Items of a streamed response. Dropping it cancels the stream on the server.
pub struct ResponseStream {
    shared: MaybeArc<Shared>,
    start: Option<(Vec<u8>, Priority)>,
    rx: Option<mpsc::Receiver<Vec<u8>>>,
    end: Option<StreamEnd>,
    guard: Option<CancelGuard>,
    done: bool,
}

impl ResponseStream {
    /// Next item; `None` after a successful end, `Some(Err(_))` once on failure.
    pub async fn next(&mut self) -> Option<Result<Vec<u8>, TransportError>> {
        if self.done {
            return None;
        }
        if let Some((payload, priority)) = self.start.take() {
            let shared = &self.shared;
            let open = async move {
                let conn = shared.active_conn().await?;
                conn.open_stream(payload, priority, shared.config.event_capacity)
                    .await
            };
            match timeout(shared.config.request_timeout, open).await {
                Ok(Ok((rx, end, guard))) => {
                    self.rx = Some(rx);
                    self.end = Some(end);
                    self.guard = Some(guard);
                }
                Ok(Err(e)) => {
                    self.done = true;
                    return Some(Err(e));
                }
                Err(_) => {
                    self.done = true;
                    return Some(Err(TransportError::RequestTimeout));
                }
            }
        }
        if let Some(data) = self.rx.as_mut()?.recv().await {
            return Some(Ok(data));
        }
        // All items are consumed; the outcome tells a complete stream from a broken one.
        let outcome = match self.end.take() {
            Some(end) => end.await.unwrap_or(Err(TransportError::ConnectionLost)),
            None => Err(TransportError::ConnectionLost),
        };
        self.finish();
        outcome.err().map(Err)
    }

    fn finish(&mut self) {
        self.done = true;
        if let Some(mut guard) = self.guard.take() {
            guard.disarm();
        }
    }
}
