# pv_link

Adapters of the pv_link transport over the sans-IO core `pv_link_core`: WebSocket links, tasks, the mux,
connection setup, client and server. It owns sockets, timers and key storage; the wire format is the core's.

- `src/` - the crate: client, server, connection, mux, links, auth hooks, key storage
- `tests/` - client and server end to end over real WebSockets, backoff strategies
- `tools/` - agent tools (ub-mode checks)
