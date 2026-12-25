# crypto

Device key storage; the keys and Noise themselves come from `pv_link_core`.

- `mod.rs` - re-exports of the core's crypto and the key stores
- `keystore.rs` - key store trait, memory and file stores, load-or-create of a device key
