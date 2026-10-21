//! Background task owning the connection lifecycle of a `TransportClient`.

use super::Shared;
use super::conn::ClientConn;
use super::dial::{DialError, Dialed, dial};
use super::profile::{
    Endpoint, EndpointId, EndpointKind, NetworkHint, ServerProfile, ssid_matches,
};
use super::state::{ConnectionEvent, TransportState};
use crate::connection::ConnectionId;
use crate::crypto::{PublicKey, load_or_create_device_key};
use crate::error::TransportError;
use crate::frame::CloseReason;
use crate::runtime::{BoxFuture, Duration, Instant, sleep_until, spawn_detached};
use std::future::pending;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

/// A connection that dies sooner than this counts as a failed attempt (no immediate retry).
const MIN_HEALTHY_LIFETIME: Duration = Duration::from_secs(10);

pub(crate) enum Command {
    SetProfile(ServerProfile),
    Network(NetworkHint),
    Force(Option<EndpointId>),
    ProvideCredentials,
    ReconnectNow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Terminal {
    Version,
    ServerKey,
    Unauthorized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Idle,
    Dialing,
    Online,
    Backoff { until: Instant },
    Offline,
    Terminal(Terminal),
}

#[derive(Clone)]
enum Report {
    Connecting,
    Switching { from: EndpointId },
}

type CycleResult = Result<(Endpoint, Dialed), DialError>;

struct DialTask {
    switch: bool,
    fut: BoxFuture<'static, CycleResult>,
}

enum Wake {
    Shutdown,
    Command(Command),
    Dialed(CycleResult),
    ActiveLost,
    BackoffElapsed,
    RttChanged,
    UpgradeDue,
}

pub(crate) struct Supervisor {
    shared: Arc<Shared>,
    commands: mpsc::UnboundedReceiver<Command>,
    profile: Option<ServerProfile>,
    hint: Option<NetworkHint>,
    attempt: u32,
    mode: Mode,
    active: Option<Arc<ClientConn>>,
    active_since: Option<Instant>,
    rtt: Option<watch::Receiver<Option<Duration>>>,
    dial: Option<DialTask>,
    last_connection: Option<ConnectionId>,
    /// Next background attempt to reach a better ranked endpoint.
    next_upgrade: Option<Instant>,
}

impl Supervisor {
    pub(crate) fn new(shared: Arc<Shared>, commands: mpsc::UnboundedReceiver<Command>) -> Self {
        Self {
            shared,
            commands,
            profile: None,
            hint: None,
            attempt: 0,
            mode: Mode::Idle,
            active: None,
            active_since: None,
            rtt: None,
            dial: None,
            last_connection: None,
            next_upgrade: None,
        }
    }

    pub(crate) async fn run(mut self) {
        loop {
            let wake = tokio::select! {
                _ = self.shared.shutdown.cancelled() => Wake::Shutdown,
                cmd = self.commands.recv() => cmd.map_or(Wake::Shutdown, Wake::Command),
                res = next_dial(&mut self.dial) => Wake::Dialed(res),
                _ = active_closed(&self.active) => Wake::ActiveLost,
                _ = backoff_elapsed(self.mode) => Wake::BackoffElapsed,
                _ = rtt_changed(&mut self.rtt) => Wake::RttChanged,
                _ = deadline(self.next_upgrade) => Wake::UpgradeDue,
            };
            match wake {
                Wake::Shutdown => break,
                Wake::Command(cmd) => self.on_command(cmd),
                Wake::Dialed(res) => {
                    let switch = self.dial.take().is_some_and(|d| d.switch);
                    self.on_dialed(switch, res);
                }
                Wake::ActiveLost => self.on_active_lost(),
                Wake::BackoffElapsed => self.start_cycle(),
                Wake::RttChanged => self.publish_online(),
                Wake::UpgradeDue => {
                    self.next_upgrade = None;
                    self.try_switch();
                }
            }
        }
        self.dial = None;
        self.drop_active(CloseReason::Normal);
        self.set_state(TransportState::Idle);
        tracing::debug!("transport supervisor stopped");
    }

    // ---------------------------------------------------------------------
    // Commands
    // ---------------------------------------------------------------------

    fn on_command(&mut self, cmd: Command) {
        match cmd {
            Command::SetProfile(profile) => self.on_set_profile(profile),
            Command::Network(hint) => self.on_network(hint),
            Command::Force(id) => {
                let Some(profile) = self.profile.as_mut() else {
                    return;
                };
                profile.forced_endpoint = id.clone();
                match (self.mode, id) {
                    (Mode::Online, Some(id)) => {
                        if self.active.as_ref().is_none_or(|a| a.endpoint.id != id) {
                            self.restart(CloseReason::Normal);
                        }
                    }
                    (Mode::Online, None) => self.try_switch(),
                    _ => self.restart(CloseReason::Normal),
                }
            }
            Command::ProvideCredentials => {
                if self.mode == Mode::Terminal(Terminal::Unauthorized) {
                    self.restart(CloseReason::Normal);
                }
            }
            Command::ReconnectNow => match self.mode {
                Mode::Backoff { .. }
                | Mode::Offline
                | Mode::Idle
                | Mode::Terminal(Terminal::Version) => self.restart(CloseReason::Normal),
                Mode::Online | Mode::Dialing | Mode::Terminal(_) => {}
            },
        }
    }

    fn on_set_profile(&mut self, profile: ServerProfile) {
        let keep = self.profile.as_ref().is_some_and(|old| {
            old.id == profile.id
                && old.endpoints == profile.endpoints
                && old.forced_endpoint == profile.forced_endpoint
                && (profile.server_key.is_none() || profile.server_key == old.server_key)
        }) && matches!(self.mode, Mode::Online | Mode::Dialing);
        if keep {
            // Typically the app storing the learned TOFU key: no reconnect needed.
            let learned = self.profile.as_ref().and_then(|p| p.server_key);
            self.profile = Some(ServerProfile {
                server_key: profile.server_key.or(learned),
                ..profile
            });
            return;
        }
        self.profile = Some(profile);
        self.restart(CloseReason::Normal);
    }

    fn on_network(&mut self, hint: NetworkHint) {
        // Platforms repeat the same network often (signal changes); only a real change acts.
        if self.hint.as_ref() == Some(&hint) {
            return;
        }
        self.hint = Some(hint.clone());
        match self.mode {
            Mode::Terminal(_) => {}
            Mode::Online => {
                if hint == NetworkHint::None {
                    self.dial = None;
                    self.drop_active(CloseReason::Normal);
                    self.enter_offline();
                    return;
                }
                let local_gone = self
                    .active
                    .as_ref()
                    .is_some_and(|a| local_unreachable(&a.endpoint, &hint));
                if local_gone {
                    // The old local connection is almost certainly dead: do not wait for heartbeat.
                    self.restart(CloseReason::Normal);
                } else {
                    self.try_switch();
                }
            }
            Mode::Idle | Mode::Dialing | Mode::Backoff { .. } | Mode::Offline => {
                self.attempt = 0;
                self.start_cycle();
            }
        }
    }

    // ---------------------------------------------------------------------
    // Dialing
    // ---------------------------------------------------------------------

    /// Drop everything and start a fresh cycle.
    fn restart(&mut self, reason: CloseReason) {
        self.dial = None;
        self.drop_active(reason);
        self.attempt = 0;
        self.start_cycle();
    }

    fn start_cycle(&mut self) {
        self.dial = None;
        let Some(profile) = self.profile.as_ref() else {
            self.mode = Mode::Idle;
            self.set_state(TransportState::Idle);
            return;
        };
        if self.hint == Some(NetworkHint::None) {
            self.enter_offline();
            return;
        }
        let candidates = profile.candidates(self.hint.as_ref());
        if candidates.is_empty() {
            self.enter_offline();
            return;
        }
        let fut = run_cycle(
            Arc::clone(&self.shared),
            candidates,
            profile.server_key,
            profile.id.clone(),
            Report::Connecting,
        );
        self.dial = Some(DialTask {
            switch: false,
            fut: Box::pin(fut),
        });
        self.mode = Mode::Dialing;
    }

    /// While online, try endpoints ranked above the active one in the background.
    fn try_switch(&mut self) {
        if self.dial.is_some() {
            return;
        }
        let (Some(profile), Some(active)) = (self.profile.as_ref(), self.active.as_ref()) else {
            return;
        };
        let candidates = profile.candidates(self.hint.as_ref());
        let rank = candidates
            .iter()
            .position(|ep| ep.id == active.endpoint.id)
            .unwrap_or(candidates.len());
        let better: Vec<Endpoint> = candidates.into_iter().take(rank).collect();
        if better.is_empty() {
            return;
        }
        self.next_upgrade = None;
        tracing::debug!(from = %active.endpoint.id, to = %better[0].id, "trying a better endpoint");
        let fut = run_cycle(
            Arc::clone(&self.shared),
            better,
            profile.server_key,
            profile.id.clone(),
            Report::Switching {
                from: active.endpoint.id.clone(),
            },
        );
        self.dial = Some(DialTask {
            switch: true,
            fut: Box::pin(fut),
        });
    }

    fn on_dialed(&mut self, switch: bool, result: CycleResult) {
        let still_online = self.active.as_ref().is_some_and(|a| a.is_open());
        match result {
            Ok((endpoint, dialed)) => self.activate(endpoint, dialed),
            Err(e) if switch && still_online => {
                tracing::debug!(error = ?e, "background switch failed; keeping current connection");
                self.schedule_upgrade();
                self.publish_online();
            }
            Err(DialError::Transient(e)) => {
                self.attempt = self.attempt.saturating_add(1);
                let delay = self.shared.config.backoff.next_delay(self.attempt);
                tracing::debug!(error = %e, attempt = self.attempt, ?delay, "connect cycle failed");
                self.mode = Mode::Backoff {
                    until: Instant::now() + delay,
                };
                self.set_state(TransportState::Reconnecting {
                    attempt: self.attempt,
                    retry_in: delay,
                });
            }
            Err(DialError::VersionMismatch { client, server }) => {
                self.enter_terminal(
                    Terminal::Version,
                    TransportState::VersionMismatch { client, server },
                );
            }
            Err(DialError::ServerKeyMismatch { expected, actual }) => {
                tracing::warn!(%expected, %actual, "server key mismatch");
                self.enter_terminal(
                    Terminal::ServerKey,
                    TransportState::ServerKeyMismatch { expected, actual },
                );
            }
            Err(DialError::Unauthorized) => {
                self.enter_terminal(Terminal::Unauthorized, TransportState::Unauthorized);
            }
        }
    }

    fn activate(&mut self, endpoint: Endpoint, dialed: Dialed) {
        if let Some(profile) = self.profile.as_mut()
            && profile.server_key.is_none()
        {
            profile.server_key = Some(dialed.server_key);
            self.shared
                .conn_events
                .publish(ConnectionEvent::ServerKeyLearned {
                    public_key: dialed.server_key,
                    fingerprint: dialed.server_key.fingerprint(),
                });
        }
        let auth_payload = dialed.auth_payload;
        let conn = ClientConn::start(
            dialed.core,
            dialed.inbound,
            endpoint.clone(),
            Arc::clone(&self.shared.events),
        );
        if let Some(old) = self.active.replace(Arc::clone(&conn))
            && old.is_open()
        {
            tracing::debug!(from = %old.endpoint.id, to = %endpoint.id, "switched endpoint");
            spawn_detached(old.drain(self.shared.config.drain_timeout));
        }
        let resumed_from = self.last_connection.replace(conn.id());
        self.rtt = Some(conn.rtt());
        self.active_since = Some(Instant::now());
        self.mode = Mode::Online;
        self.schedule_upgrade();
        self.shared.active.send_replace(Some(Arc::clone(&conn)));
        self.shared
            .conn_events
            .publish(ConnectionEvent::Established {
                connection_id: conn.id(),
                endpoint: endpoint.id,
                resumed_from,
                auth_payload,
            });
        self.publish_online();
    }

    fn on_active_lost(&mut self) {
        let lived = self.active_since.map(|t| t.elapsed());
        self.drop_active(CloseReason::Normal);
        if let Some(dial) = self.dial.as_mut() {
            // A background switch becomes the main connection attempt.
            dial.switch = false;
            self.mode = Mode::Dialing;
            return;
        }
        if lived.is_some_and(|l| l < MIN_HEALTHY_LIFETIME) {
            self.on_dialed(
                false,
                Err(DialError::Transient(TransportError::ConnectionLost)),
            );
        } else {
            self.attempt = 0;
            self.start_cycle();
        }
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    fn drop_active(&mut self, reason: CloseReason) {
        self.rtt = None;
        self.active_since = None;
        self.next_upgrade = None;
        let Some(conn) = self.active.take() else {
            return;
        };
        conn.close(reason);
        self.shared.active.send_replace(None);
        self.shared.conn_events.publish(ConnectionEvent::Lost {
            connection_id: conn.id(),
            reason: conn.close_info().map(|i| i.reason),
        });
    }

    /// Plan a background attempt if a better ranked endpoint than the active one exists.
    fn schedule_upgrade(&mut self) {
        self.next_upgrade = None;
        let interval = self.shared.config.upgrade_interval;
        let (Some(profile), Some(active)) = (self.profile.as_ref(), self.active.as_ref()) else {
            return;
        };
        if interval.is_zero() {
            return;
        }
        let best = profile.candidates(self.hint.as_ref()).into_iter().next();
        if best.is_some_and(|ep| ep.id != active.endpoint.id) {
            self.next_upgrade = Some(Instant::now() + interval);
        }
    }

    fn enter_offline(&mut self) {
        self.mode = Mode::Offline;
        self.set_state(TransportState::Offline);
    }

    fn enter_terminal(&mut self, terminal: Terminal, state: TransportState) {
        self.dial = None;
        self.drop_active(CloseReason::Normal);
        self.mode = Mode::Terminal(terminal);
        self.set_state(state);
    }

    fn publish_online(&self) {
        if self.mode != Mode::Online || self.dial.as_ref().is_some_and(|d| d.switch) {
            return;
        }
        let Some(active) = self.active.as_ref() else {
            return;
        };
        let rtt = self.rtt.as_ref().and_then(|r| *r.borrow());
        self.set_state(TransportState::Online {
            endpoint: active.endpoint.id.clone(),
            kind: active.endpoint.kind.tag(),
            rtt,
        });
    }

    fn set_state(&self, state: TransportState) {
        self.shared.set_state(state);
    }
}

/// On cellular or a foreign Wi-Fi a home LAN address cannot be reached.
fn local_unreachable(active: &Endpoint, hint: &NetworkHint) -> bool {
    let EndpointKind::Local { ssids } = &active.kind else {
        return false;
    };
    match hint {
        NetworkHint::Cellular | NetworkHint::None => true,
        NetworkHint::Wifi { ssid: Some(_) } => {
            !ssids.is_empty() && !ssid_matches(active, Some(hint))
        }
        NetworkHint::Wifi { ssid: None } | NetworkHint::Ethernet => false,
    }
}

async fn run_cycle(
    shared: Arc<Shared>,
    candidates: Vec<Endpoint>,
    pinned: Option<PublicKey>,
    profile_id: String,
    report: Report,
) -> CycleResult {
    let device = load_or_create_device_key(shared.keys.as_ref(), &profile_id)?;
    let mut last = TransportError::ConnectionFailed("no endpoints".into());
    for endpoint in candidates {
        shared.set_state(match &report {
            Report::Connecting => TransportState::Connecting {
                endpoint: endpoint.id.clone(),
            },
            Report::Switching { from } => TransportState::Switching {
                from: from.clone(),
                to: endpoint.id.clone(),
            },
        });
        match dial(
            &endpoint,
            pinned,
            &device,
            &shared.config,
            shared.auth.as_ref(),
        )
        .await
        {
            Ok(dialed) => return Ok((endpoint, dialed)),
            Err(DialError::Transient(e)) => {
                tracing::debug!(endpoint = %endpoint.id, error = %e, "endpoint failed");
                last = e;
            }
            Err(terminal) => return Err(terminal),
        }
    }
    Err(DialError::Transient(last))
}

async fn next_dial(dial: &mut Option<DialTask>) -> CycleResult {
    match dial {
        Some(task) => task.fut.as_mut().await,
        None => pending().await,
    }
}

async fn active_closed(active: &Option<Arc<ClientConn>>) {
    match active {
        Some(conn) => conn.closed().await,
        None => pending().await,
    }
}

async fn backoff_elapsed(mode: Mode) {
    match mode {
        Mode::Backoff { until } => sleep_until(until).await,
        _ => pending().await,
    }
}

async fn deadline(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => pending().await,
    }
}

async fn rtt_changed(rtt: &mut Option<watch::Receiver<Option<Duration>>>) {
    match rtt {
        Some(rx) => {
            if rx.changed().await.is_err() {
                pending::<()>().await;
            }
        }
        None => pending().await,
    }
}
