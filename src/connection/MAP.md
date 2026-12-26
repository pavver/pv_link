# connection

One connection, shared by client and server: its setup and its running tasks.

- `mod.rs` - connection ids, close info and the connection limits with their checks
- `setup.rs` - link I/O around the core's setup: read one message, give up on a link, check protocol names
- `core.rs` - reader, writer and timer tasks driving the core's Session, plus async send backpressure
