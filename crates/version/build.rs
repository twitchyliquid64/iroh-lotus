//! Derives the shared human-facing version string for the iroh-lotus binaries
//! and sets it as `LOTUS_VERSION` / `LOTUS_LONG_VERSION` for `src/lib.rs`.
//!
//! The source of truth is `git describe` against `v*` tags (the SemVer release
//! tags), NOT the Cargo `version` field:
//!
//! - HEAD is exactly `v1.2.3` (clean)          -> `1.2.3`
//! - N commits past `v1.2.3`                   -> `1.2.4-dev.<N>.g<hash>`
//! - N commits past a pre-release `v1.2.3-rc1` -> `1.2.3-rc1.dev.<N>.g<hash>`
//! - dirty working tree                        -> `+dirty` build metadata appended
//! - no `v*` tag reachable, or no git repo     -> the crate's Cargo version (fallback)
//!
//! Commits past a release are encoded as a **pre-release** (`-dev.<N>.g<hash>`),
//! not as build metadata, so they order correctly under SemVer 2.0. A build N
//! commits past `v1.2.3` sorts ABOVE `1.2.3` and BELOW the next release. SemVer
//! ignores build metadata (anything after `+`) for precedence, so with build
//! metadata every post-release build would compare equal to the release. `<N>` is
//! a numeric pre-release identifier, so more commits give a higher version.
//! `--match 'v*'` limits describe to version tags, so it ignores all other tags
//! in the repo.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    emit_rerun_triggers();

    let cargo_version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let dirty = is_dirty();

    let (version, long_version) = match describe() {
        Some(desc) => {
            let v = to_semver(&desc, dirty.unwrap_or(false));
            (v.clone(), v)
        }
        // No v* tag is reachable (or there is no git): the version is the Cargo
        // version. The long form still contains the commit id when git is
        // available, so you can identify a dev build from an untagged tree.
        None => {
            let long = match (short_hash(), dirty) {
                (Some(hash), Some(d)) => {
                    format!("{cargo_version} ({}{hash})", if d { "dirty " } else { "" })
                }
                _ => cargo_version.clone(),
            };
            (cargo_version, long)
        }
    };

    if dirty == Some(true) && std::env::var("PROFILE").as_deref() == Ok("release") {
        println!("cargo::warning=Building a release binary from an unclean working tree!!");
        println!("cargo::warning=Always build production binaries from a clean checkout.");
    }

    println!("cargo:rustc-env=LOTUS_VERSION={version}");
    println!("cargo:rustc-env=LOTUS_LONG_VERSION={long_version}");
}

/// Converts `git describe --tags --match 'v*'` output into a SemVer string that
/// orders correctly (see the module docs).
///
/// - `v1.2.3`               -> `1.2.3`
/// - `v1.2.3-5-g86ce5c3a`   -> `1.2.4-dev.5.g86ce5c3a`   (release base: bump patch)
/// - `v1.2.3-rc1-5-gabc123` -> `1.2.3-rc1.dev.5.gabc123` (pre-release base: extend)
///
/// A dirty tree adds `+dirty` build metadata. Output that does not match the
/// `-<count>-g<hash>` describe suffix (e.g. a pre-release tag exactly on HEAD)
/// is returned unchanged.
fn to_semver(describe: &str, dirty: bool) -> String {
    let core = describe.strip_prefix('v').unwrap_or(describe);
    let mut out = match core.rsplitn(3, '-').collect::<Vec<_>>()[..] {
        [hash, count, base]
            if count.bytes().all(|b| b.is_ascii_digit())
                && hash
                    .strip_prefix('g')
                    .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())) =>
        {
            // A dev build `count` commits past tag `base`. Encode it as a
            // pre-release so it sorts above `base` but below the next release.
            if base.contains('-') {
                // `base` already contains a pre-release (e.g. `0.5.0-rc1`). Extend
                // it, so `0.5.0-rc1.dev.N` > `0.5.0-rc1` and < `0.5.0`.
                format!("{base}.dev.{count}.{hash}")
            } else if let Some(next) = bump_patch(base) {
                // Released tag `X.Y.Z`: this build comes before `X.Y.(Z+1)`.
                format!("{next}-dev.{count}.{hash}")
            } else {
                // `base` is not a plain `X.Y.Z`. Still emit a pre-release from it.
                format!("{base}-dev.{count}.{hash}")
            }
        }
        _ => core.to_string(),
    };
    if dirty {
        // Pre-release uses `-`, so build metadata always starts a new `+` group.
        out.push_str("+dirty");
    }
    out
}

/// Increments the patch of a plain `X.Y.Z` (all-numeric) core, e.g. `1.2.3` ->
/// `1.2.4`. Returns `None` if `v` is not exactly three numeric dot-separated
/// components.
fn bump_patch(v: &str) -> Option<String> {
    let parts: Vec<&str> = v.split('.').collect();
    let [major, minor, patch] = parts[..] else {
        return None;
    };
    let all_numeric = [major, minor, patch]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let patch: u64 = patch.parse().ok()?;
    all_numeric.then(|| format!("{major}.{minor}.{}", patch + 1))
}

/// Runs `git describe` limited to `v*` version tags. Returns `None` on any
/// failure (no matching tag is reachable, a shallow clone has no tags, or there
/// is no git repo).
fn describe() -> Option<String> {
    non_empty_stdout(&["describe", "--tags", "--match", "v*", "--abbrev=8"])
}

/// Returns the short HEAD hash. It is used only to identify untagged dev builds.
fn short_hash() -> Option<String> {
    non_empty_stdout(&["rev-parse", "--short=8", "HEAD"])
}

/// Returns `Some(true)`/`Some(false)` when git is available, `None` when it is not.
fn is_dirty() -> Option<bool> {
    let out = Command::new("git")
        .args(["status", "--porcelain=v1"])
        .output()
        .ok()?;
    out.status.success().then_some(!out.stdout.is_empty())
}

/// Tells Cargo to recompute when HEAD moves, a tag is added, or the index changes.
/// This keeps the version current without a rerun on every build.
/// Caveat: an *unstaged* edit changes neither HEAD nor the index, so the
/// `+dirty` marker updates only at the next git operation (or source change).
fn emit_rerun_triggers() {
    let Some(git_dir) = absolute_git_dir() else {
        // No git (e.g. a source tarball): there is nothing to watch. The version
        // is the fallback.
        return;
    };
    // `refs/tags` (a dir) detects new loose tags. `packed-refs` detects packed
    // tags. `HEAD`/`index` detect checkouts and staging.
    for entry in ["HEAD", "index", "packed-refs", "refs/tags"] {
        let path = git_dir.join(entry);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    // The concrete ref HEAD points at (e.g. refs/heads/main) changes on each commit.
    if let Ok(head) = std::fs::read_to_string(git_dir.join("HEAD"))
        && let Some(target) = head.strip_prefix("ref:").map(str::trim)
    {
        let refp = git_dir.join(target);
        if refp.exists() {
            println!("cargo:rerun-if-changed={}", refp.display());
        }
    }
}

/// Returns the absolute path to the git dir. It resolves worktrees and separate git dirs.
fn absolute_git_dir() -> Option<PathBuf> {
    non_empty_stdout(&["rev-parse", "--absolute-git-dir"]).map(PathBuf::from)
}

/// Runs `git <args>` and returns trimmed stdout, or `None` on failure/empty output.
fn non_empty_stdout(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}
