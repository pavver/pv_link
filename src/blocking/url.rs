//! Plain `ws://host[:port][/path]` URL parser without external crates.

use crate::error::TransportError;

/// Parsed `ws://host[:port][/path]` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WsUrl {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
}

impl WsUrl {
    pub(crate) fn host_header(&self) -> String {
        if self.port == 80 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub(crate) fn socket_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Parse a plain `ws://host[:port][/path]` URL without external crates.
pub(crate) fn parse_ws_url(url: &str) -> Result<WsUrl, TransportError> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(TransportError::InvalidUrl(url.to_string()));
    }
    let rest = url
        .strip_prefix("ws://")
        .ok_or_else(|| TransportError::InvalidUrl(url.to_string()))?;
    let (authority, path) = split_authority_path(rest);
    let (host, port) = parse_authority(authority, url)?;
    Ok(WsUrl {
        host: host.to_string(),
        port,
        path,
    })
}

fn split_authority_path(rest: &str) -> (&str, String) {
    match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
        None => (rest, "/".to_string()),
    }
}

fn parse_authority<'a>(authority: &'a str, url: &str) -> Result<(&'a str, u16), TransportError> {
    if authority.is_empty() || authority.contains('@') {
        return Err(TransportError::InvalidUrl(url.to_string()));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) => parse_host_port(host, port_str, url),
        None => Ok((authority, 80)),
    }
}

fn parse_host_port<'a>(
    host: &'a str,
    port_str: &str,
    url: &str,
) -> Result<(&'a str, u16), TransportError> {
    let valid_parts = !host.is_empty()
        && !host.contains(':')
        && !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit());
    if !valid_parts {
        return Err(TransportError::InvalidUrl(url.to_string()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| TransportError::InvalidUrl(url.to_string()))?;
    if port == 0 {
        return Err(TransportError::InvalidUrl(url.to_string()));
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parser_accepts_valid_ws_urls() -> Result<(), TransportError> {
        assert_eq!(
            parse_ws_url("ws://example.com")?,
            WsUrl {
                host: "example.com".into(),
                port: 80,
                path: "/".into(),
            }
        );
        assert_eq!(
            parse_ws_url("ws://example.com:8080")?,
            WsUrl {
                host: "example.com".into(),
                port: 8080,
                path: "/".into(),
            }
        );
        assert_eq!(
            parse_ws_url("ws://example.com:8080/ws/v1?token=a")?,
            WsUrl {
                host: "example.com".into(),
                port: 8080,
                path: "/ws/v1?token=a".into(),
            }
        );
        assert_eq!(
            parse_ws_url("ws://example.com?token=a")?,
            WsUrl {
                host: "example.com".into(),
                port: 80,
                path: "/?token=a".into(),
            }
        );
        assert_eq!(
            parse_ws_url("ws://127.0.0.1:9000/link")?,
            WsUrl {
                host: "127.0.0.1".into(),
                port: 9000,
                path: "/link".into(),
            }
        );
        Ok(())
    }

    #[test]
    fn url_parser_rejects_bad_schemes_ports_and_garbage() {
        for bad in [
            "wss://example.com",
            "http://example.com",
            "garbage",
            "ws://",
            "ws://:80",
            "ws://example.com:",
            "ws://example.com:0",
            "ws://example.com:65536",
            "ws://example.com:99999",
            "ws://example.com:abc",
            "ws://user@example.com",
            "ws://example.com/a b",
            "ws://a:b:80",
        ] {
            assert!(
                matches!(parse_ws_url(bad), Err(TransportError::InvalidUrl(_))),
                "expected InvalidUrl for {bad:?}"
            );
        }
    }
}
