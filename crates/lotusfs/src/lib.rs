//! The filer client as a command: `lotusfs`.
//!
//! [`cli`] is the command itself. It is in the library, as for `filerd`.
//! Thus `tests/commands.rs` runs both commands in one process, as an
//! operator and a user do. The test parses the commands from arguments and
//! runs them against a real lotusd and real endpoints on loopback. It
//! mounts nothing, so it needs nothing from the host.
//!
//! [`fuse`] shows a volume to the kernel through FUSE requests. A mount is
//! Linux only. It uses `fuser` without libfuse, and `fusermount3` does the
//! mount. [`fuse::Volume`] is the FUSE layer without the kernel, and the
//! test calls it directly. The module also builds on macOS (with the
//! `macos-no-mount` feature of `fuser`), but it cannot mount there.

pub mod cli;
pub mod fuse;
mod report;

pub use report::Format;
