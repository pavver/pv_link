# blocking

Blocking (`std::net` and pushed-frame) adapter for targets without tokio (such as ESP-IDF). Owns the
minimal WebSocket client, pushed-frame server link, synchronous setup loops and dedicated I/O thread;
the wire protocol is the core's.

- `mod.rs` - public re-exports of the blocking connection, configs, auth hooks, responder and pushed link
- `link.rs` - crate-internal `FrameLink` trait implemented for `WsStream<TcpStream>`
- `pushed.rs` - `FrameSink`, `FrameFeeder` and bounded pushed-frame `FrameLink` for external WS hosts
- `url.rs` - plain `ws://` URL parser and host/socket formatting
- `ws.rs` - HTTP/1.1 WebSocket upgrade and RFC 6455 framing over `Read + Write`
- `setup.rs` - `BlockingConfig`, `BlockingAuth` trait and synchronous `ClientSetup` driver
- `accept.rs` - accepting side: `BlockingServerConfig`, `BlockingAcceptAuth`, `ServerSetup` driver, `accept`
- `conn.rs` - `BlockingConnection`, `BlockingResponder`, shared session state and backpressure condvar
- `io.rs` - dedicated I/O thread loop over `FrameLink`, timeout handling and inbound event dispatch
