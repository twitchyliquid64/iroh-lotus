//! The shared version identity for the iroh-lotus binaries (`lotusd`, `lotusctl`).
//! The build derives it from `git describe` against `v*` tags, so both binaries
//! report the same version. See `build.rs` for the exact scheme.

/// The compact version. It is a SemVer string such as `1.2.3` or
/// `1.2.4-dev.5.g86ce5c3a`, or the crate's Cargo version when no `v*` tag is
/// reachable. `-V` shows it.
pub const VERSION: &str = env!("LOTUS_VERSION");

/// The verbose version that `--version` shows. For untagged dev builds it
/// contains the commit id. It is equal to [`VERSION`] when a `v*` tag is reachable.
pub const LONG_VERSION: &str = env!("LOTUS_LONG_VERSION");
