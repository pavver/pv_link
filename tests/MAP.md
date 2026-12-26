# tests

End to end tests of the crate as its users see it.

- `common/` - shared test server helpers for integration tests
- `integration.rs` - client and server over real WebSockets: auth, requests, streams, close, switching
- `blocking.rs` - blocking `std::net` client end to end against the tokio server
- `blocking_server.rs` - blocking pushed-frame server end to end against the tokio `TransportClient`
- `browser.rs` - the wasm32 client in headless Chromium against `examples/browser_peer.rs`
- `backoff_tests.rs` - reconnect backoff strategies
- `config.rs` - client and server configurations refuse the same bad names and limits
