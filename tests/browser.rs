//! End-to-end tests of `TransportClient` running in a real browser (wasm32 + gloo-net)
//! against the native tokio peer (`examples/browser_peer.rs`).
//!
//! Run via `tools/browser-test.sh`.

#![cfg(target_arch = "wasm32")]

use pv_link::client::ConstantBackoff;
use pv_link::runtime::{Duration, spawn, timeout};
use pv_link::{
    ClientConfig, Endpoint, EndpointId, EndpointKind, Incoming, MemoryKeyStore, NoAuth, Priority,
    PublicKey, ServerProfile, TransportClient, TransportState,
};
use std::sync::Arc;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

const STALL_GUARD: Duration = Duration::from_secs(15);

/// Read the peer address and public key injected at compile time by `tools/browser-test.sh`.
fn peer_from_env() -> (String, PublicKey) {
    let addr = option_env!("PV_LINK_PEER_ADDR")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            panic!("PV_LINK_PEER_ADDR is not set; run these tests with tools/browser-test.sh")
        });
    let key_hex = option_env!("PV_LINK_PEER_KEY")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            panic!("PV_LINK_PEER_KEY is not set; run these tests with tools/browser-test.sh")
        });
    let key = decode_public_key(key_hex);
    (addr.to_string(), key)
}

/// Decode a 64-character hexadecimal string into a `PublicKey`.
fn decode_public_key(hex: &str) -> PublicKey {
    assert_eq!(
        hex.len(),
        64,
        "PV_LINK_PEER_KEY must be 64 hex characters, got {}",
        hex.len()
    );
    let mut bytes = [0u8; 32];
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for (slot, chunk) in bytes.iter_mut().zip(pairs) {
        let pair = std::str::from_utf8(chunk).expect("PV_LINK_PEER_KEY must be ASCII hex");
        *slot = u8::from_str_radix(pair, 16).expect("PV_LINK_PEER_KEY must be valid hex");
    }
    PublicKey::from_slice(&bytes).expect("32-byte slice is a valid PublicKey")
}

/// Connect a fresh browser `TransportClient` to the native peer and wait until it is online.
async fn connect_client(profile_id: &str) -> TransportClient {
    let (addr, server_key) = peer_from_env();
    let mut config = ClientConfig::new("TEST", "1").expect("valid client config");
    config.backoff = Arc::new(ConstantBackoff::new(Duration::from_millis(200)));
    config.request_timeout = STALL_GUARD;

    let client = TransportClient::new(config, Arc::new(NoAuth), Arc::new(MemoryKeyStore::new()));
    let mut state = client.state();
    let profile = ServerProfile {
        id: profile_id.into(),
        endpoints: vec![Endpoint {
            id: EndpointId::new("peer"),
            url: format!("ws://{addr}"),
            kind: EndpointKind::Remote,
            enabled: true,
        }],
        server_key: Some(server_key),
        forced_endpoint: None,
    };
    client.set_profile(profile).expect("valid server profile");

    wait_online(&mut state).await;
    client
}

/// Wait until the transport state reports online, bounded by `STALL_GUARD`.
async fn wait_online(rx: &mut tokio::sync::watch::Receiver<TransportState>) {
    timeout(STALL_GUARD, async {
        if rx.borrow_and_update().is_online() {
            return;
        }
        while rx.changed().await.is_ok() {
            if rx.borrow_and_update().is_online() {
                return;
            }
        }
        panic!("transport state channel closed before going online");
    })
    .await
    .expect("timed out waiting for browser client to connect");
}

#[wasm_bindgen_test]
async fn connect_and_request_response() {
    let client = connect_client("browser-echo").await;
    let reply = timeout(
        STALL_GUARD,
        client.request(b"hello-browser".to_vec(), Priority::Normal),
    )
    .await
    .expect("request timed out")
    .expect("echo request failed");
    assert_eq!(reply, b"hello-browser");
    client.shutdown();
}

#[wasm_bindgen_test]
async fn streamed_response() {
    let client = connect_client("browser-stream").await;
    let mut stream = client.request_stream(b"stream:5".to_vec(), Priority::Stream);
    let items = timeout(STALL_GUARD, async {
        let mut collected = Vec::new();
        while let Some(item) = stream.next().await {
            collected.push(item.expect("stream item failed"));
        }
        collected
    })
    .await
    .expect("stream timed out");

    let expected: Vec<Vec<u8>> = (0..5).map(|i| format!("item-{i}").into_bytes()).collect();
    assert_eq!(items, expected);
    client.shutdown();
}

#[wasm_bindgen_test]
async fn events_both_ways() {
    let client = connect_client("browser-events").await;
    let mut events = client.incoming_events();

    timeout(
        STALL_GUARD,
        client.send_event(b"ping-event".to_vec(), Priority::Normal),
    )
    .await
    .expect("send_event timed out")
    .expect("send_event failed");

    let pushed = timeout(STALL_GUARD, events.recv())
        .await
        .expect("waiting for pong-event timed out")
        .expect("incoming_events channel closed");
    assert_eq!(pushed, b"pong-event");
    client.shutdown();
}

#[wasm_bindgen_test]
async fn server_request_answered_through_incoming_requests() {
    let client = connect_client("browser-incoming").await;
    let mut incoming = client.incoming_requests();

    spawn(async move {
        if let Some((Incoming::Request { id, payload, .. }, responder)) = incoming.recv().await {
            assert_eq!(payload, b"from-server");
            responder
                .respond(id, b"from-browser".to_vec())
                .await
                .expect("responder.respond failed");
        }
    });

    let reply = timeout(
        STALL_GUARD,
        client.request(b"ask-me".to_vec(), Priority::Normal),
    )
    .await
    .expect("ask-me request timed out")
    .expect("ask-me request failed");
    assert_eq!(reply, b"from-browser");
    client.shutdown();
}
