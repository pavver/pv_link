use crate::error::TransportError;
use crate::runtime::MaybeSendSync;
use parking_lot::Mutex;
use pv_link_core::Keypair;
use std::collections::HashMap;

/// Persistent storage of device keys, one key pair per server profile.
///
/// Android (secure storage) and browser (IndexedDB) implementations live in the application.
pub trait KeyStore: MaybeSendSync {
    fn load_device_key(&self, profile_id: &str) -> Result<Option<Keypair>, TransportError>;
    fn save_device_key(&self, profile_id: &str, key: &Keypair) -> Result<(), TransportError>;
    fn delete_device_key(&self, profile_id: &str) -> Result<(), TransportError>;
}

/// Load the device key of a profile or generate and persist a new one.
pub fn load_or_create_device_key(
    store: &dyn KeyStore,
    profile_id: &str,
) -> Result<Keypair, TransportError> {
    if let Some(key) = store.load_device_key(profile_id)? {
        return Ok(key);
    }
    let key = Keypair::generate()?;
    store.save_device_key(profile_id, &key)?;
    tracing::info!(
        profile = profile_id,
        fingerprint = %key.public.fingerprint(),
        "generated new device key"
    );
    Ok(key)
}

/// In-memory key store for tests and ephemeral clients.
#[derive(Default)]
pub struct MemoryKeyStore {
    keys: Mutex<HashMap<String, Keypair>>,
}

impl MemoryKeyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyStore for MemoryKeyStore {
    fn load_device_key(&self, profile_id: &str) -> Result<Option<Keypair>, TransportError> {
        Ok(self.keys.lock().get(profile_id).cloned())
    }

    fn save_device_key(&self, profile_id: &str, key: &Keypair) -> Result<(), TransportError> {
        self.keys.lock().insert(profile_id.to_string(), key.clone());
        Ok(())
    }

    fn delete_device_key(&self, profile_id: &str) -> Result<(), TransportError> {
        self.keys.lock().remove(profile_id);
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use file::FileKeyStore;

#[cfg(not(target_arch = "wasm32"))]
mod file {
    use super::{KeyStore, Keypair, TransportError};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    /// Key files in a directory, one `<profile>.key` file (64 bytes, mode 0600) per profile.
    pub struct FileKeyStore {
        dir: PathBuf,
    }

    impl FileKeyStore {
        pub fn new(dir: impl Into<PathBuf>) -> Self {
            Self { dir: dir.into() }
        }

        fn path(&self, profile_id: &str) -> PathBuf {
            self.dir.join(format!("{}.key", file_stem(profile_id)))
        }
    }

    /// Profile ids are used verbatim when safe, otherwise hex-encoded.
    fn file_stem(profile_id: &str) -> String {
        let safe = !profile_id.is_empty()
            && !profile_id.starts_with('.')
            && profile_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
        if safe {
            profile_id.to_string()
        } else {
            let hex: String = profile_id.bytes().map(|b| format!("{b:02x}")).collect();
            format!("x{hex}")
        }
    }

    fn io_err(path: &Path, e: std::io::Error) -> TransportError {
        TransportError::KeyStore(format!("{}: {e}", path.display()))
    }

    impl KeyStore for FileKeyStore {
        fn load_device_key(&self, profile_id: &str) -> Result<Option<Keypair>, TransportError> {
            let path = self.path(profile_id);
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let bytes = zeroize::Zeroizing::new(bytes);
                    Ok(Some(Keypair::from_bytes(&bytes)?))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(io_err(&path, e)),
            }
        }

        fn save_device_key(&self, profile_id: &str, key: &Keypair) -> Result<(), TransportError> {
            std::fs::create_dir_all(&self.dir).map_err(|e| io_err(&self.dir, e))?;
            let path = self.path(profile_id);
            let tmp = path.with_extension("key.tmp");
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&tmp).map_err(|e| io_err(&tmp, e))?;
            file.write_all(&key.to_bytes())
                .and_then(|_| file.sync_all())
                .map_err(|e| io_err(&tmp, e))?;
            std::fs::rename(&tmp, &path).map_err(|e| io_err(&path, e))
        }

        fn delete_device_key(&self, profile_id: &str) -> Result<(), TransportError> {
            let path = self.path(profile_id);
            match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(io_err(&path, e)),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::crypto::keystore::load_or_create_device_key;

        #[test]
        fn file_store_round_trip() -> Result<(), TransportError> {
            let dir = std::env::temp_dir()
                .join(format!("notifiapp-transport-keys-{}", std::process::id()));
            let store = FileKeyStore::new(&dir);
            let first = load_or_create_device_key(&store, "home/server")?;
            let second = load_or_create_device_key(&store, "home/server")?;
            assert_eq!(first.public, second.public);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let meta = std::fs::metadata(store.path("home/server"))
                    .map_err(|e| TransportError::KeyStore(e.to_string()))?;
                assert_eq!(meta.permissions().mode() & 0o777, 0o600);
            }
            store.delete_device_key("home/server")?;
            assert!(store.load_device_key("home/server")?.is_none());
            let _ = std::fs::remove_dir_all(&dir);
            Ok(())
        }

        #[test]
        fn unsafe_profile_ids_are_encoded() {
            assert_eq!(file_stem("home"), "home");
            assert_eq!(file_stem("../x"), "x2e2e2f78");
        }
    }
}
