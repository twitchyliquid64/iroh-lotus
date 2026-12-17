//! The device key, kept in a file.

use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
};

use iroh_base::SecretKey;
use rand::{TryRng, rngs::SysRng};

use crate::DeviceId;

/// The reason why a key could not be loaded or created.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("{what} {}", path.display())]
    Io {
        what: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} holds {len} bytes, not a 32-byte key", path.display())]
    Length { path: PathBuf, len: usize },
    #[error("drawing a key from the system's entropy")]
    Entropy(#[source] rand::rngs::SysError),
}

/// The long-lived key of a device. The ledger lists its [`DeviceId`]. It
/// signs delegations, and it is never the key of an endpoint of a client.
#[derive(Debug, Clone)]
pub struct DeviceKey(SecretKey);

impl DeviceKey {
    /// The device key with secret `secret`.
    pub fn from_secret(secret: SecretKey) -> Self {
        Self(secret)
    }

    /// The id that the ledger lists.
    pub fn id(&self) -> DeviceId {
        DeviceId(self.0.public())
    }

    /// The secret key.
    pub fn secret(&self) -> &SecretKey {
        &self.0
    }

    /// Loads the key from the file at `path`. If the file does not exist, it
    /// makes a new random key and saves it with mode 0600.
    pub fn load_or_create(path: &Path) -> Result<Self, KeyError> {
        load_or_create(path).map(Self)
    }
}

/// Loads the secret key in the file at `path`. If the file does not exist,
/// it makes a new random key and saves it with mode 0600.
///
/// The file holds the 32 raw bytes of the secret.
pub fn load_or_create(path: &Path) -> Result<SecretKey, KeyError> {
    let io = |what| {
        move |source| KeyError::Io {
            what,
            path: path.to_path_buf(),
            source,
        }
    };
    match fs::read(path) {
        Ok(bytes) => <[u8; 32]>::try_from(bytes.as_slice())
            .map(|secret| SecretKey::from_bytes(&secret))
            .map_err(|_| KeyError::Length {
                path: path.to_path_buf(),
                len: bytes.len(),
            }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir).map_err(io("creating"))?;
            }
            let mut secret = [0u8; 32];
            SysRng
                .try_fill_bytes(&mut secret)
                .map_err(KeyError::Entropy)?;

            let mut options = fs::OpenOptions::new();
            // `create_new`: a key file that appeared after the read belongs
            // to another process. Do not overwrite it.
            options.write(true).create_new(true);
            // Create the file as 0600. Never create it wider and then narrow it.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(path).map_err(io("creating"))?;
            file.write_all(&secret).map_err(io("saving"))?;
            file.sync_all().map_err(io("saving"))?;
            Ok(SecretKey::from_bytes(&secret))
        }
        Err(e) => Err(io("reading")(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_created_once_and_kept() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state/key");

        let first = DeviceKey::load_or_create(&path).unwrap();
        let second = DeviceKey::load_or_create(&path).unwrap();
        assert_eq!(first.id(), second.id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_file_that_is_not_a_key_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"short").unwrap();

        assert!(matches!(
            DeviceKey::load_or_create(&path),
            Err(KeyError::Length { len: 5, .. })
        ));
    }
}
