//! The state of a lotus-git client: `~/.lotus_git/`.
//!
//! ```text
//! ~/.lotus_git/
//!   key           the device key (0600, made on first use)
//!   config.toml   name, lotus_state_dir, relay: all optional
//!   cache/        the last known address of each repository, as tickets
//! ```
//!
//! The environment overrides the files: `LOTUS_GIT_HOME` the directory,
//! `LOTUS_GIT_KEY` the key file, `LOTUS_GIT_RELAY` the relay setting and
//! `LOTUS_STATE_DIR` the state directory of the local lotusd.

use std::{
    io,
    path::{Path, PathBuf},
};

use git_proto::Repos;
use lotus_auth::{DeviceKey, KeyError};
use serde::Deserialize;
use service_ledger::{ClientName, Ledger};
use service_runtime::{Relay, RelayError};

/// The directory below the home directory of the user.
const DIR_NAME: &str = ".lotus_git";

/// The configuration file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The name under which `enroll` lists this client.
    pub name: Option<ClientName>,
    /// The state directory of the local lotusd.
    pub lotus_state_dir: Option<PathBuf>,
    /// The relay setting: `none`, `n0`, `ledger`, or a relay URL.
    pub relay: Option<String>,
}

/// The reason why the state of the client could not be read.
#[derive(Debug, thiserror::Error)]
pub enum HomeError {
    #[error("no home directory found; set LOTUS_GIT_HOME")]
    NoHome,
    #[error("reading {}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} is not a valid configuration", path.display())]
    Config {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("the relay setting")]
    Relay(#[source] RelayError),
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// The state of a client.
#[derive(Debug)]
pub struct Home {
    dir: PathBuf,
    key: PathBuf,
    config: Config,
}

impl Home {
    /// The state from the environment and the files.
    pub fn from_env() -> Result<Self, HomeError> {
        let dir = std::env::var_os("LOTUS_GIT_HOME")
            .map(PathBuf::from)
            .or_else(|| dirs::home_dir().map(|home| home.join(DIR_NAME)))
            .ok_or(HomeError::NoHome)?;
        let key = std::env::var_os("LOTUS_GIT_KEY")
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.join("key"));
        Self::at(dir, key)
    }

    /// The state in `dir`, with the device key in the file `key`.
    pub fn at(dir: PathBuf, key: PathBuf) -> Result<Self, HomeError> {
        let path = dir.join("config.toml");
        let config = match std::fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).map_err(|source| HomeError::Config {
                path: path.clone(),
                source,
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Config::default(),
            Err(source) => return Err(HomeError::Read { path, source }),
        };
        Ok(Self { dir, key, config })
    }

    /// The directory of the state.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The device key, made on first use.
    pub fn device(&self) -> Result<DeviceKey, HomeError> {
        Ok(DeviceKey::load_or_create(&self.key)?)
    }

    /// The relay setting: the environment, then the configuration, then n0.
    pub fn relay(&self) -> Result<Relay, HomeError> {
        std::env::var("LOTUS_GIT_RELAY")
            .ok()
            .or_else(|| self.config.relay.clone())
            .map_or(Ok(Relay::N0), |text| text.parse().map_err(HomeError::Relay))
    }

    /// The name under which `enroll` lists this client by default.
    pub fn name(&self) -> Option<ClientName> {
        self.config.name.clone().or_else(|| ClientName::of_host(""))
    }

    /// The `repos` namespace of the local lotusd: the environment, then the
    /// configuration, then where lotusd keeps its state.
    pub fn ledger(&self) -> Result<Ledger<Repos>, service_ledger::Error> {
        Ledger::in_state_dir(
            std::env::var_os("LOTUS_STATE_DIR")
                .map(PathBuf::from)
                .or_else(|| self.config.lotus_state_dir.clone()),
        )
    }

    /// The directory of the cache of addresses.
    pub fn cache(&self) -> PathBuf {
        self.dir.join("cache")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_config_reads_and_refuses_what_it_does_not_know() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "name = \"laptop\"\nrelay = \"none\"\n",
        )
        .unwrap();
        let home = Home::at(dir.path().to_path_buf(), dir.path().join("key")).unwrap();
        assert_eq!(home.config.name.unwrap().as_str(), "laptop");
        assert_eq!(home.config.relay.as_deref(), Some("none"));

        std::fs::write(dir.path().join("config.toml"), "nmae = \"x\"\n").unwrap();
        assert!(matches!(
            Home::at(dir.path().to_path_buf(), dir.path().join("key")),
            Err(HomeError::Config { .. })
        ));
    }
}
