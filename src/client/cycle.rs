//! One connection attempt: the candidate endpoints in order until one connects.

use super::Shared;
use super::dial::{DialError, Dialed, dial};
use super::profile::{Endpoint, EndpointId};
use super::state::{ConnectionEvent, TransportState};
use crate::crypto::{PublicKey, load_or_create_device_key};
use crate::error::TransportError;
use crate::runtime::MaybeArc;

/// How the attempt shows in the transport state.
#[derive(Clone)]
pub(super) enum Report {
    Connecting,
    Switching { from: EndpointId },
}

/// The endpoint that connected and its connection, or why none did.
pub(super) type CycleResult = Result<(Endpoint, Dialed), DialError>;

pub(super) async fn run_cycle(
    shared: MaybeArc<Shared>,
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
                shared.conn_events.publish(ConnectionEvent::AttemptFailed {
                    endpoint: endpoint.id.clone(),
                    error: e.clone(),
                });
                last = e;
            }
            Err(terminal) => return Err(terminal),
        }
    }
    Err(DialError::Transient(last))
}
