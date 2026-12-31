# tests

End to end tests of the crate as its users see it.

- `common/` - shared test server helpers for integration tests
- `integration.rs` - client and server over real WebSockets: auth, requests, streams, close, switching
- `blocking.rs` - blocking `std::net` client end to end against the tokio server
- `hub.rs` - single-thread blocking `Hub` server end to end against the tokio `TransportClient`
- `hub_dial.rs` - a `Hub` dialing the tokio server and answering it, from its thread and from others
- `handshake_heap.rs` - counting-allocator regression bound on transient handshake heap peak
- `browser.rs` - the wasm32 client in headless Chromium against `examples/browser_peer.rs`
- `backoff_tests.rs` - reconnect backoff strategies
- `config.rs` - client and server configurations refuse the same bad names and limits
- `attempts.rs` - a refused connection attempt reaches the application with its endpoint and cause
