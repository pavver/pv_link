# blocking

Blocking (`std::net`) client adapter for targets without tokio (such as ESP-IDF). Owns the minimal
WebSocket client, synchronous setup loop and dedicated I/O thread; the wire protocol is the core's.

- `mod.rs` - public re-exports of the blocking client, config, auth hook and responder
- `url.rs` - plain `ws://` URL parser and host/socket formatting
- `ws.rs` - HTTP/1.1 WebSocket upgrade and RFC 6455 framing over `Read + Write`
- `setup.rs` - `BlockingConfig`, `BlockingAuth` trait and synchronous `ClientSetup` driver
- `conn.rs` - `BlockingClient`, `BlockingResponder`, shared session state and backpressure condvar
- `io.rs` - dedicated socket I/O thread loop, timeout handling and inbound event dispatch
