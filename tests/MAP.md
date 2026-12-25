# tests

End to end tests of the crate as its users see it.

- `integration.rs` - client and server over real WebSockets: auth, requests, streams, close, switching
- `backoff_tests.rs` - reconnect backoff strategies
- `config.rs` - client and server configurations refuse the same bad names and limits
