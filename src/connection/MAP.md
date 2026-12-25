# connection

One connection, shared by client and server: its setup and its running tasks.

- `mod.rs` - connection ids, close info and the connection limits with their checks
- `setup.rs` - version exchange, Noise handshake and the auth phase over a raw link
- `cipher.rs` - sealing and opening halves of the channel (Noise, or plain in tests)
- `core.rs` - reader and writer tasks, heartbeat and RTT
