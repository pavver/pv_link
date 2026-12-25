# server

The server side: accept one WebSocket and hand the connection to the application.

- `mod.rs` - `accept`: version exchange, Noise XX and authentication
- `config.rs` - server configuration, key and limits
- `handle.rs` - connection handle, incoming messages and their receiver
