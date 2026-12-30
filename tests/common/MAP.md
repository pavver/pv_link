# common

Shared helpers for integration tests. Owns test server wiring; test cases live in `tests/*.rs`.

- `mod.rs` - `RawServer` and `start_raw_server` over ephemeral local TCP listeners
- `pushed.rs` - `HubWsServer`, `start_hub_ws_server` and tokio client helpers for `Hub` tests
