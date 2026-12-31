# pv_link

Byte transport between devices, clients and servers. It knows nothing about protocol types: requests,
responses and events are opaque bytes. The protocol code itself (framing, reassembly, the outgoing mux,
Noise XX, connection setup, the session with heartbeat and close) is the sans-IO core [pv_link_core](https://github.com/pavver/pv_link_core); this crate runs it.

```text
WebSocket (tokio-tungstenite / gloo-net)
  → "NAME VERSION" / PROTOCOL_ACCEPTED
  → Noise_XX_25519_ChaChaPoly_BLAKE2b (persistent device key, pinned server key)
  → Auth (known device key, or login + password once)
  → chunks: 8-byte header + ≤ chunk_size payload, one chunk per WS message
  → WFQ over chunks (RealTime 8 / Normal 4 / Stream 2 / Bulk 1), control frames first
```

## Adapters

| Where | Status |
|---|---|
| Native (tokio): client and server | works; the client builds for `aarch64-linux-android` (CI) |
| Browser (wasm, `gloo-net`): client | works |
| Blocking (`std::net` client / single-thread `Hub` server that can also dial one, feature `blocking`) | works: tested on the host against tokio server and client, checked for `xtensa-esp32s3-espidf` |

## Features

- Server key pinning (TOFU) and fingerprints for people.
- Known device key connects without a password; an unknown one logs in once.
- 16 KiB chunks with interleaved reassembly; WFQ per chunk, control frames out of band.
- Delay-based flow window for `Stream` / `Bulk` (LEDBAT-like): bulk transfers yield to requests.
- Bounded queues with backpressure instead of silent drops.
- Separate reader and writer tasks; heartbeat with RTT.
- Symmetric requests, events, streamed responses, streamed request bodies and cancellation in both directions.
- A server profile with several endpoints, LAN first, seamless switching between them.
- Each failed connection attempt is reported with its cause (`ConnectionEvent::AttemptFailed`), including the reason a server gives when it closes the WebSocket.

| Feature | Default | Description |
|---|---|---|
| `ws` | yes | WebSocket client (native and wasm32); implies `crypto`. Native `wss://` uses its own rustls config with aws-lc-rs and the system's root certificates |
| `tls-webpki-roots` | no | also trust the Mozilla roots built into the binary; Android needs it, since rustls cannot read its system store |
| `crypto` | yes | key stores (keys and Noise come from the core) |
| `server` | no | server side `accept`, native only |
| `blocking` | no | blocking client (`std::net`) and single-thread pushed-frame `Hub` server (native only, no tokio runtime required); implies `crypto` |
| `insecure-plain` | no | unencrypted channel, tests only |

## Browser tests

`tools/browser-test.sh` runs the wasm32 client in headless Chrome against a native peer
(`examples/browser_peer.rs`). It needs `wasm-bindgen-cli` matching the locked `wasm-bindgen`, a
Chrome or Chromium binary in `CHROME_BIN` and its matching chromedriver in `CHROMEDRIVER`.

## Use

```rust,ignore
let config = ClientConfig::new("MY_APP", PROTOCOL_VERSION)?;
let client = TransportClient::new(config, Arc::new(MyAuth), Arc::new(FileKeyStore::new(dir)));
client.set_profile(profile)?;
let response = client.request(bytes, Priority::Normal).await?;
```

```rust,ignore
let config = Arc::new(ServerConfig::new("MY_APP", PROTOCOL_VERSION, server_keypair)?);
let mut conn = pv_link::accept(ws, config, auth).await?;
while let Some(Incoming::Request { id, payload, .. }) = conn.incoming.recv().await {
    conn.handle.respond(id, process(payload).await).await?;
}
```

## Origin

Split from `notifiapp-transport` (same author, MIT), with its history.

## License

MIT
