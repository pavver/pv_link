# blocking

Blocking (`std::net` and pushed-frame) adapter for targets without tokio (such as ESP-IDF). Owns the
minimal WebSocket client, single-thread pushed-frame server hub, setup drivers and client I/O thread;
the wire protocol is the core's.

- `mod.rs` - public re-exports of the blocking client, hub, configs, auth hooks, responder and pushed link
- `pushed.rs` - `FrameSink`, `FrameFeeder` and shared `HubInboxState` condvar wake queue
- `url.rs` - plain `ws://` URL parser and host/socket formatting
- `ws.rs` - HTTP/1.1 WebSocket upgrade and RFC 6455 framing over `Read + Write`
- `setup.rs` - `BlockingConfig`, `BlockingAuth` trait and synchronous `ClientSetup` driver
- `accept.rs` - hub setup: `HubConfig`, `BlockingAcceptAuth`, step-driven `ActiveHandshake` (either role)
- `hub.rs` - public `Hub`, `HubHandle`, `HubHandler` and `HubCtx` API for the single-thread server
- `dial.rs` - connections the hub dials itself: split WebSocket, the hub's sink and `DialedLink` pump
- `hub_loop.rs` - single-thread `HubLoop` event loop and `HubSession` state over all connections
- `conn.rs` - `BlockingConnection`, `BlockingResponder`, shared session state and backpressure condvar
- `io.rs` - dedicated client I/O thread loop over `WsStream` and shared refusal/timeout helpers
