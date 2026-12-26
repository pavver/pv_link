# pv_link

Adapters of the pv_link transport over the sans-IO core `pv_link_core`: WebSocket links, tasks,
connection setup, client and server. It owns sockets, timers and key storage; the wire format is the core's.

- `src/` - the crate: client, server, connection, links, auth hooks, key storage
- `examples/` - runnable programs: the native peer the browser tests talk to
- `tests/` - client and server end to end over real WebSockets and in a browser, backoff strategies
- `tools/` - agent tools (ub-mode checks) and the browser test runner
