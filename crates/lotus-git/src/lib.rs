//! Git over iroh, for repositories that `gitd` serves and a lotus ledger
//! lists.
//!
//! - `lotus-git` ([`cli`]) prints the device id of the client, enrolls it,
//!   prints tickets, and lists and creates repositories in the ledger.
//! - `git-remote-lotus` ([`helper`]) is the remote helper that git runs for
//!   `lotus://NAME` and `lotus::TICKET` remotes.
//!
//! The state of a client is in `~/.lotus_git/` ([`home`]).
//!
//! `tests/git.rs` runs real git through the built `git-remote-lotus` binary,
//! against a gitd and a lotusd in the test process.

pub mod cli;
pub mod helper;
pub mod home;
