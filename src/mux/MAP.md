# mux

The outgoing multiplexer: messages queue per priority and are cut into chunks as they go.

- `mod.rs` - WFQ over chunks, bounded queues, control frames out of band
- `delay.rs` - delay-based flow window for Stream and Bulk (LEDBAT-like)
