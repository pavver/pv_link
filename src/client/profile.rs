use crate::crypto::PublicKey;
use crate::error::TransportError;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Stable identifier of an endpoint inside a profile.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EndpointId(pub String);

impl EndpointId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }
}

impl fmt::Display for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How an endpoint is reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndpointKind {
    /// Home network address; preferred when the current Wi-Fi SSID is listed.
    Local { ssids: Vec<String> },
    /// Public address (white IP / domain).
    Remote,
    /// Development server; used only through `forced_endpoint`.
    Dev,
}

impl EndpointKind {
    pub fn tag(&self) -> EndpointKindTag {
        match self {
            Self::Local { .. } => EndpointKindTag::Local,
            Self::Remote => EndpointKindTag::Remote,
            Self::Dev => EndpointKindTag::Dev,
        }
    }
}

/// Endpoint kind without data, for state reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EndpointKindTag {
    Local,
    Remote,
    Dev,
}

/// One server address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: EndpointId,
    /// `ws://ip:port/ws` or `wss://domain/ws`.
    pub url: String,
    pub kind: EndpointKind,
    pub enabled: bool,
}

/// Server profile owned by the application and handed to the transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerProfile {
    /// Stable profile id; selects the device key in the `KeyStore`.
    pub id: String,
    pub endpoints: Vec<Endpoint>,
    /// Pinned server key; `None` until the first connection (TOFU).
    pub server_key: Option<PublicKey>,
    /// Use only this endpoint.
    pub forced_endpoint: Option<EndpointId>,
}

/// Network change reported by the application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkHint {
    Wifi {
        ssid: Option<String>,
    },
    Cellular,
    Ethernet,
    /// No network at all.
    None,
}

impl ServerProfile {
    /// Validate endpoint URLs and ids.
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.id.is_empty() {
            return Err(TransportError::InvalidConfig(
                "profile id must not be empty".into(),
            ));
        }
        for (i, ep) in self.endpoints.iter().enumerate() {
            crate::link::validate_url(&ep.url)?;
            if self.endpoints[..i].iter().any(|other| other.id == ep.id) {
                return Err(TransportError::InvalidConfig(format!(
                    "duplicate endpoint id {}",
                    ep.id
                )));
            }
        }
        Ok(())
    }

    pub fn endpoint(&self, id: &EndpointId) -> Option<&Endpoint> {
        self.endpoints.iter().find(|ep| &ep.id == id)
    }

    /// Endpoints to try, best first.
    ///
    /// Forced endpoint → only it. Otherwise: `Local` whose SSID matches the current Wi-Fi,
    /// then `Remote`, then other `Local` endpoints (Ethernet / unknown SSID). `Dev` never.
    pub fn candidates(&self, hint: Option<&NetworkHint>) -> Vec<Endpoint> {
        if let Some(forced) = &self.forced_endpoint {
            return self.endpoint(forced).cloned().into_iter().collect();
        }
        let enabled = || self.endpoints.iter().filter(|ep| ep.enabled);
        let mut out: Vec<Endpoint> = enabled()
            .filter(|ep| ssid_matches(ep, hint))
            .cloned()
            .collect();
        out.extend(
            enabled()
                .filter(|ep| ep.kind == EndpointKind::Remote)
                .cloned(),
        );
        out.extend(
            enabled()
                .filter(|ep| {
                    matches!(ep.kind, EndpointKind::Local { .. }) && !ssid_matches(ep, hint)
                })
                .cloned(),
        );
        out
    }
}

/// `true` for a `Local` endpoint listing the current Wi-Fi SSID.
pub(crate) fn ssid_matches(ep: &Endpoint, hint: Option<&NetworkHint>) -> bool {
    match (&ep.kind, hint) {
        (EndpointKind::Local { ssids }, Some(NetworkHint::Wifi { ssid: Some(ssid) })) => {
            ssids.iter().any(|s| s == ssid)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(id: &str, kind: EndpointKind) -> Endpoint {
        Endpoint {
            id: EndpointId::new(id),
            url: format!("ws://{id}.example:1/ws"),
            kind,
            enabled: true,
        }
    }

    fn profile() -> ServerProfile {
        ServerProfile {
            id: "home".into(),
            endpoints: vec![
                ep("remote", EndpointKind::Remote),
                ep(
                    "lan",
                    EndpointKind::Local {
                        ssids: vec!["HomeNet".into()],
                    },
                ),
                ep("dev", EndpointKind::Dev),
            ],
            server_key: None,
            forced_endpoint: None,
        }
    }

    fn ids(eps: &[Endpoint]) -> Vec<&str> {
        eps.iter().map(|e| e.id.0.as_str()).collect()
    }

    #[test]
    fn local_first_on_home_wifi() {
        let hint = NetworkHint::Wifi {
            ssid: Some("HomeNet".into()),
        };
        assert_eq!(ids(&profile().candidates(Some(&hint))), ["lan", "remote"]);
    }

    #[test]
    fn remote_first_elsewhere() {
        assert_eq!(
            ids(&profile().candidates(Some(&NetworkHint::Cellular))),
            ["remote", "lan"]
        );
        assert_eq!(ids(&profile().candidates(None)), ["remote", "lan"]);
    }

    #[test]
    fn forced_and_disabled() {
        let mut p = profile();
        p.forced_endpoint = Some(EndpointId::new("dev"));
        assert_eq!(ids(&p.candidates(None)), ["dev"]);
        p.forced_endpoint = None;
        p.endpoints[0].enabled = false;
        assert_eq!(ids(&p.candidates(None)), ["lan"]);
    }

    #[test]
    fn validation() {
        let mut p = profile();
        assert!(p.validate().is_ok());
        p.endpoints[0].url = "http://x".into();
        assert!(p.validate().is_err());
    }
}
