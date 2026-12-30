//! A failed connection attempt is reported with its cause, not only as a later timeout.

use std::sync::Arc;
use std::time::Duration;

use futures_util::SinkExt;
use pv_link::client::{ConstantBackoff, Endpoint, EndpointId, EndpointKind};
use pv_link::crypto::MemoryKeyStore;
use pv_link::{
    ClientConfig, ConnectionEvent, NoAuth, ServerProfile, TransportClient, TransportError,
};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// Accept WebSocket upgrades and close each one at once with 1013 "try again later", as a server
/// at its connection limit does.
async fn busy_server() -> Result<std::net::SocketAddr, std::io::Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let busy = CloseFrame {
                    code: CloseCode::Again,
                    reason: "busy".into(),
                };
                if let Err(error) = ws.close(Some(busy)).await {
                    tracing::debug!("busy server close: {error}");
                }
                if let Err(error) = ws.flush().await {
                    tracing::debug!("busy server flush: {error}");
                }
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn a_refused_attempt_is_reported_with_its_endpoint_and_cause() -> TestResult {
    let addr = busy_server().await?;
    let mut config = ClientConfig::new("TEST", "1")?;
    config.backoff = Arc::new(ConstantBackoff::new(Duration::from_millis(200)));
    let client = TransportClient::new(config, Arc::new(NoAuth), Arc::new(MemoryKeyStore::new()));
    let mut events = client.connection_events();
    client.set_profile(ServerProfile {
        id: "busy".into(),
        endpoints: vec![Endpoint {
            id: EndpointId::new("lan"),
            url: format!("ws://{addr}"),
            kind: EndpointKind::Remote,
            enabled: true,
        }],
        server_key: None,
        forced_endpoint: None,
    })?;

    let event = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await?
        .ok_or("connection event stream ended")?;

    match event {
        ConnectionEvent::AttemptFailed { endpoint, error } => {
            assert_eq!(endpoint, EndpointId::new("lan"));
            assert!(
                error.to_string().contains("busy"),
                "the cause names the server's reason: {error}"
            );
            assert!(matches!(error, TransportError::ConnectionFailed(_)));
        }
        other => panic!("expected AttemptFailed, got {other:?}"),
    }
    client.shutdown();
    Ok(())
}
