//! The filer client as a command: `lotusfs`.
//!
//! [`cli`] is the command itself. [`fuse`] shows a volume to the kernel
//! through FUSE requests. It builds on all platforms that support FUSE,
//! mounts only on Linux, and its tests do not mount.

pub mod cli;
pub mod fuse;
mod report;

pub use report::Format;
