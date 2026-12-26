# client

The client: one server profile with several endpoints, seamless switching, requests and events.

- `mod.rs` - `TransportClient`, its requests, upload bodies, response streams and incoming requests
- `config.rs` - client configuration and limits
- `profile.rs` - server profile, endpoints and their kinds
- `dial.rs` - opening one connection: link, version, Noise, key check, auth
- `cycle.rs` - one connection attempt over the candidate endpoints in order
- `conn.rs` - client view of an established `Peer`, `Responder` and `IncomingRequestReceiver`
- `supervisor.rs` - background task owning the connection lifecycle
- `policy.rs` - pure decisions: what a command or a new profile changes, when a caller gives up
- `backoff.rs` - reconnect backoff strategies
- `events.rs` - event and connection event hubs and receivers
- `state.rs` - transport state and connection events
