//! Pure decisions of the client: what a command or a new profile changes, when a caller gives up.

use super::profile::{EndpointId, ServerProfile};
use super::state::TransportState;
use crate::error::TransportError;
use crate::runtime::{Duration, Instant};

/// States the supervisor leaves only on an application action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Terminal {
    Version,
    ServerKey,
    Unauthorized,
}

/// What the supervisor is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Idle,
    Dialing,
    Online,
    Backoff { until: Instant },
    Offline,
    Terminal(Terminal),
}

/// What forcing an endpoint, or lifting the force, asks of the supervisor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ForceAction {
    Restart,
    TrySwitch,
    Keep,
}

pub(super) fn on_force(
    mode: Mode,
    active: Option<&EndpointId>,
    forced: Option<&EndpointId>,
) -> ForceAction {
    match (mode, forced) {
        (Mode::Online, Some(id)) if active == Some(id) => ForceAction::Keep,
        (Mode::Online, None) => ForceAction::TrySwitch,
        _ => ForceAction::Restart,
    }
}

/// `reconnect_now()` restarts a client that waits; one that connects or is blocked stays.
pub(super) fn reconnect_now_restarts(mode: Mode) -> bool {
    matches!(
        mode,
        Mode::Backoff { .. } | Mode::Offline | Mode::Idle | Mode::Terminal(Terminal::Version)
    )
}

/// A new profile that differs only by a server key learned on this connection keeps it.
pub(super) fn keeps_connection(
    old: Option<&ServerProfile>,
    new: &ServerProfile,
    mode: Mode,
) -> bool {
    let same = old.is_some_and(|old| {
        old.id == new.id
            && old.endpoints == new.endpoints
            && old.forced_endpoint == new.forced_endpoint
            && (new.server_key.is_none() || new.server_key == old.server_key)
    });
    same && matches!(mode, Mode::Online | Mode::Dialing)
}

/// For a caller waiting on a connection: fail now, wait at most the given time, or wait (`None`).
pub(super) fn wait_for(
    state: &TransportState,
    offline_for: Duration,
    grace: Duration,
) -> Result<Option<Duration>, TransportError> {
    match state {
        TransportState::Unauthorized => Err(TransportError::Unauthorized),
        TransportState::VersionMismatch { client, server } => {
            Err(TransportError::VersionMismatch {
                client: client.clone(),
                server: server.clone(),
            })
        }
        TransportState::ServerKeyMismatch { expected, actual } => {
            Err(TransportError::ServerKeyMismatch {
                expected: expected.clone(),
                actual: actual.clone(),
            })
        }
        TransportState::Offline if offline_for >= grace => Err(TransportError::Offline),
        TransportState::Offline => Ok(Some(grace - offline_for)),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PublicKey;

    fn id(name: &str) -> EndpointId {
        EndpointId::new(name)
    }

    fn profile(key: Option<u8>) -> ServerProfile {
        ServerProfile {
            id: "home".into(),
            endpoints: Vec::new(),
            server_key: key.map(|b| PublicKey([b; 32])),
            forced_endpoint: None,
        }
    }

    const WAITING: [Mode; 4] = [
        Mode::Idle,
        Mode::Offline,
        Mode::Dialing,
        Mode::Terminal(Terminal::Unauthorized),
    ];

    #[test]
    fn forcing_the_active_endpoint_keeps_it_and_another_restarts() {
        let (a, b) = (id("a"), id("b"));
        assert_eq!(
            on_force(Mode::Online, Some(&a), Some(&a)),
            ForceAction::Keep
        );
        assert_eq!(
            on_force(Mode::Online, Some(&a), Some(&b)),
            ForceAction::Restart
        );
        assert_eq!(on_force(Mode::Online, None, Some(&a)), ForceAction::Restart);
        assert_eq!(
            on_force(Mode::Online, Some(&a), None),
            ForceAction::TrySwitch
        );
        for mode in WAITING {
            assert_eq!(
                on_force(mode, Some(&a), Some(&a)),
                ForceAction::Restart,
                "{mode:?}"
            );
            assert_eq!(
                on_force(mode, Some(&a), None),
                ForceAction::Restart,
                "{mode:?}"
            );
        }
    }

    #[test]
    fn reconnect_now_restarts_only_a_waiting_client() {
        let backoff = Mode::Backoff {
            until: Instant::now(),
        };
        for mode in [
            backoff,
            Mode::Offline,
            Mode::Idle,
            Mode::Terminal(Terminal::Version),
        ] {
            assert!(reconnect_now_restarts(mode), "{mode:?}");
        }
        for mode in [
            Mode::Online,
            Mode::Dialing,
            Mode::Terminal(Terminal::ServerKey),
            Mode::Terminal(Terminal::Unauthorized),
        ] {
            assert!(!reconnect_now_restarts(mode), "{mode:?}");
        }
    }

    #[test]
    fn a_profile_that_repeats_the_learned_server_key_keeps_the_connection() {
        let old = profile(None);
        // A key the supervisor has not learned on this connection is a new pin: reconnect.
        assert!(!keeps_connection(
            Some(&old),
            &profile(Some(1)),
            Mode::Online
        ));
        assert!(keeps_connection(Some(&old), &profile(None), Mode::Dialing));
        let pinned = profile(Some(1));
        assert!(keeps_connection(
            Some(&pinned),
            &profile(None),
            Mode::Online
        ));
        assert!(keeps_connection(
            Some(&pinned),
            &profile(Some(1)),
            Mode::Online
        ));
        assert!(!keeps_connection(
            Some(&pinned),
            &profile(Some(2)),
            Mode::Online
        ));
        assert!(!keeps_connection(None, &old, Mode::Online));
        assert!(!keeps_connection(Some(&old), &old, Mode::Offline));

        let mut other = profile(None);
        other.id = "work".into();
        assert!(!keeps_connection(Some(&old), &other, Mode::Online));
        let mut forced = profile(None);
        forced.forced_endpoint = Some(id("a"));
        assert!(!keeps_connection(Some(&old), &forced, Mode::Online));
    }

    #[test]
    fn a_waiting_caller_fails_on_a_blocked_state_and_after_the_offline_grace() {
        let grace = Duration::from_secs(5);
        let zero = Duration::ZERO;
        assert_eq!(
            wait_for(&TransportState::Unauthorized, zero, grace),
            Err(TransportError::Unauthorized)
        );
        let version = TransportState::VersionMismatch {
            client: "1".into(),
            server: "2".into(),
        };
        assert_eq!(
            wait_for(&version, zero, grace),
            Err(TransportError::VersionMismatch {
                client: "1".into(),
                server: "2".into()
            })
        );
        let key = TransportState::ServerKeyMismatch {
            expected: "A".into(),
            actual: "B".into(),
        };
        assert_eq!(
            wait_for(&key, zero, grace),
            Err(TransportError::ServerKeyMismatch {
                expected: "A".into(),
                actual: "B".into()
            })
        );
        let two = Duration::from_secs(2);
        assert_eq!(
            wait_for(&TransportState::Offline, two, grace),
            Ok(Some(Duration::from_secs(3)))
        );
        assert_eq!(
            wait_for(&TransportState::Offline, grace, grace),
            Err(TransportError::Offline)
        );
        assert_eq!(wait_for(&TransportState::Idle, grace, grace), Ok(None));
    }
}
