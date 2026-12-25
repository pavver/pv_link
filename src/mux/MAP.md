# mux

The outgoing multiplexer of a connection: `pv_link_core::mux` behind a lock, with a clock and wakeups.
Order, chunking and the flow window are the core's; this folder only shares them between tasks.

- `mod.rs` - the shared mux: lock, timestamps, writer and sender wakeups
