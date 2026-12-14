//! The location of the control socket of a daemon on this machine.

use std::path::{Path, PathBuf};

/// The environment variable from which `lotusd` and `lotusctl` get the state
/// directory. It has priority over the platform default.
pub const STATE_DIR_ENV: &str = "LOTUS_STATE_DIR";

/// The name of the control socket inside the state directory.
pub const SOCKET_NAME: &str = "local.sock";

/// The state directory of a daemon that is installed for the whole machine.
/// The shipped systemd unit (`StateDirectory=lotus`) and the container image
/// use this directory. A client uses it if the user does not run a daemon.
/// See [`find_state_dir`].
pub const SYSTEM_STATE_DIR: &str = "/var/lib/lotus";

/// StateDir returns the directory in which a daemon on this machine keeps its
/// state, as `lotusd` resolves it. This is `$LOTUS_STATE_DIR` if it is set.
/// If not, it is `iroh-lotus` under the platform state directory. On Linux,
/// the platform state directory is `$XDG_STATE_HOME`, or `~/.local/state` if
/// that is not set. Returns `None` only if the home directory is not known.
pub fn state_dir() -> Option<PathBuf> {
    state_dir_from(std::env::var_os(STATE_DIR_ENV).map(PathBuf::from))
}

/// The resolution logic of [`state_dir`], with the environment as parameters.
fn state_dir_from(overridden: Option<PathBuf>) -> Option<PathBuf> {
    overridden.or_else(|| {
        dirs::state_dir()
            .or_else(dirs::data_local_dir)
            .map(|dir| dir.join("iroh-lotus"))
    })
}

/// FindStateDir returns the state directory of the daemon that a client on
/// this machine connects to:
///  - If `$LOTUS_STATE_DIR` is set, it returns that value unchanged.
///  - If not, it returns the first directory that exists of the directory of
///    the user ([`state_dir`]) and the directory of the machine
///    ([`SYSTEM_STATE_DIR`]). Thus an operator in the group of the daemon can
///    connect to a system daemon with no configuration, and a daemon of the
///    user has priority.
///  - If neither exists, it returns the directory of the user. Thus the
///    connection error shows where `lotusd` would put the socket.
///
/// The function looks only for the directory, not for the socket. The
/// directory of a system daemon is visible to all users. A user outside its
/// group then fails at the socket, with a permission error that explains the
/// cause. If no daemon runs in the directory, the connect fails.
///
/// For clients only. `lotusd` resolves with [`state_dir`], so the
/// `lotusd init` of a user never uses the directory of the machine.
pub fn find_state_dir() -> Option<PathBuf> {
    find_state_dir_among(
        std::env::var_os(STATE_DIR_ENV).map(PathBuf::from),
        state_dir_from(None),
        Path::new(SYSTEM_STATE_DIR),
    )
}

/// The resolution logic of [`find_state_dir`], with the environment and the
/// candidates as parameters. It returns `overridden` if it is set. If not, it
/// returns the first of `user` and `system` that is a directory. If neither is
/// a directory, it returns `user`.
fn find_state_dir_among(
    overridden: Option<PathBuf>,
    user: Option<PathBuf>,
    system: &Path,
) -> Option<PathBuf> {
    overridden.or_else(|| {
        user.iter()
            .map(PathBuf::as_path)
            .chain(std::iter::once(system))
            .find(|dir| dir.is_dir())
            .map(Path::to_path_buf)
            .or(user)
    })
}

/// SocketIn returns the control socket inside `state_dir`.
pub fn socket_in(state_dir: &Path) -> PathBuf {
    state_dir.join(SOCKET_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_override_is_taken_as_given() {
        let dir = PathBuf::from("/srv/lotus");
        assert_eq!(state_dir_from(Some(dir.clone())), Some(dir));
    }

    #[test]
    fn the_default_is_under_the_platform_state_directory() {
        let dir = state_dir_from(None).expect("a home directory in the test environment");
        assert_eq!(dir.file_name().and_then(|n| n.to_str()), Some("iroh-lotus"));
        assert!(dir.is_absolute());
    }

    #[test]
    fn a_client_override_is_taken_as_given_even_when_absent() {
        let root = tempfile::tempdir().unwrap();
        let system = root.path().join("system");
        std::fs::create_dir(&system).unwrap();
        let overridden = root.path().join("nowhere");
        assert_eq!(
            find_state_dir_among(Some(overridden.clone()), None, &system),
            Some(overridden)
        );
    }

    #[test]
    fn a_users_own_daemon_wins_over_the_systems() {
        let root = tempfile::tempdir().unwrap();
        let user = root.path().join("user");
        let system = root.path().join("system");
        std::fs::create_dir(&user).unwrap();
        std::fs::create_dir(&system).unwrap();
        assert_eq!(
            find_state_dir_among(None, Some(user.clone()), &system),
            Some(user)
        );
    }

    #[test]
    fn the_system_daemon_is_found_when_the_user_has_none() {
        let root = tempfile::tempdir().unwrap();
        let user = root.path().join("user");
        let system = root.path().join("system");
        std::fs::create_dir(&system).unwrap();
        assert_eq!(
            find_state_dir_among(None, Some(user), &system),
            Some(system.clone())
        );
        assert_eq!(find_state_dir_among(None, None, &system), Some(system));
        assert_eq!(
            find_state_dir_among(None, None, &root.path().join("missing")),
            None
        );
    }

    #[test]
    fn with_no_daemon_anywhere_the_users_directory_is_named() {
        let root = tempfile::tempdir().unwrap();
        let user = root.path().join("user");
        let system = root.path().join("system");
        assert_eq!(
            find_state_dir_among(None, Some(user.clone()), &system),
            Some(user)
        );
    }

    #[test]
    fn the_socket_sits_in_the_state_directory() {
        assert_eq!(
            socket_in(Path::new("/srv/lotus")),
            PathBuf::from("/srv/lotus/local.sock")
        );
    }
}
