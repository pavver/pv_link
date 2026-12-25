# src

The crate root: public API, errors, auth hooks and the runtime shim for native and browser builds.

- `lib.rs` - crate docs, feature table and re-exports (frames come from the core)
- `error.rs` - `TransportError` and its mapping from core errors
- `auth.rs` - client and server authentication hooks and decisions
- `runtime.rs` - spawn, sleep, timeout, time and the connection clock for tokio and wasm alike
- `crypto/` - device key storage over the core's keys and Noise
- `link/` - WebSocket links, native and browser, behind one trait
- `mux/` - the outgoing mux of the core shared between a connection's tasks: lock, clock, wakeups
- `connection/` - setup before and tasks after a connection is established
- `client/` - client: server profile, endpoint choice, switching, requests and events
- `server/` - server: accept a WebSocket, connection handle and incoming messages
