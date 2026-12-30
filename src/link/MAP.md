# link

WebSocket links behind one trait, so the rest of the crate does not care where it runs.

- `mod.rs` - the link trait and its messages
- `native.rs` - tokio-tungstenite link with message size caps and its `wss://` TLS config
- `wasm.rs` - browser link over gloo-net
