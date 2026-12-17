//! The bare repositories below the root of gitd. The repository `a/b` is
//! the directory `ROOT/a/b.git`.

use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    process::Stdio,
};

use git_proto::RepoName;
use tokio::process::Command;

/// The deepest directory below the root that a scan looks into.
const MAX_DEPTH: usize = 8;

/// The directory of `name` below `root`.
pub fn path(root: &Path, name: &RepoName) -> PathBuf {
    let mut segments: Vec<&str> = name.segments().collect();
    let last = segments.pop().expect("a name has at least one segment");
    segments
        .into_iter()
        .fold(root.to_path_buf(), |path, segment| path.join(segment))
        .join(format!("{last}.git"))
}

/// Returns true if `dir` looks like a bare repository.
fn is_bare(dir: &Path) -> bool {
    dir.join("HEAD").is_file() && dir.join("objects").is_dir() && dir.join("refs").is_dir()
}

/// The names of the bare repositories below `root`. It follows no symlink,
/// and skips each directory whose path is not a valid name.
pub fn scan(root: &Path) -> io::Result<BTreeSet<RepoName>> {
    fn walk(
        root: &Path,
        dir: &Path,
        depth: usize,
        found: &mut BTreeSet<RepoName>,
    ) -> io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            // `file_type` does not follow a symlink.
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            match name.strip_suffix(".git") {
                Some(_) if is_bare(&path) => {
                    let relative = path
                        .strip_prefix(root)
                        .expect("the walk stays below the root")
                        .to_string_lossy();
                    let named = relative.strip_suffix(".git").unwrap_or(&relative);
                    match RepoName::try_new(named) {
                        Ok(repo) => {
                            found.insert(repo);
                        }
                        Err(_) => {
                            tracing::debug!(path = %path.display(), "skipping a repository whose path is not a name")
                        }
                    }
                }
                _ if depth < MAX_DEPTH && !name.starts_with('.') => {
                    walk(root, &path, depth + 1, found)?
                }
                _ => {}
            }
        }
        Ok(())
    }
    let mut found = BTreeSet::new();
    walk(root, root, 1, &mut found)?;
    Ok(found)
}

/// Returns true if the directory of `name` resolves below `root`, through
/// no symlink that leads out.
pub fn contained(root: &Path, name: &RepoName) -> bool {
    match (root.canonicalize(), path(root, name).canonicalize()) {
        (Ok(root), Ok(repo)) => repo.starts_with(root),
        _ => false,
    }
}

/// The reason why a repository could not be made.
#[derive(Debug, thiserror::Error)]
pub enum InitError {
    #[error("making the parents of {}", path.display())]
    Parents {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("running git init")]
    Spawn(#[source] io::Error),
    #[error("git init --bare {} failed: {stderr}", path.display())]
    Failed { path: PathBuf, stderr: String },
}

/// Makes the bare repository `name` below `root` with `git`, if it does
/// not exist.
pub async fn init(git: &Path, root: &Path, name: &RepoName, home: &Path) -> Result<(), InitError> {
    let path = path(root, name);
    if is_bare(&path) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|source| InitError::Parents {
                path: path.clone(),
                source,
            })?;
    }
    let output = Command::new(git)
        .args(["init", "--bare", "--quiet", "--"])
        .arg(&path)
        .env_clear()
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(InitError::Spawn)?;
    match output.status.success() {
        true => Ok(()),
        false => Err(InitError::Failed {
            path,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> RepoName {
        RepoName::try_new(text).unwrap()
    }

    #[test]
    fn a_name_is_a_path_below_the_root() {
        assert_eq!(
            path(Path::new("/srv/git"), &name("org/tool")),
            Path::new("/srv/git/org/tool.git")
        );
    }

    #[tokio::test]
    async fn made_repositories_are_found_and_others_skipped() {
        let root = tempfile::TempDir::new().unwrap();
        let home = tempfile::TempDir::new().unwrap();
        let git = Path::new("git");
        init(git, root.path(), &name("tool"), home.path())
            .await
            .unwrap();
        init(git, root.path(), &name("org/lib"), home.path())
            .await
            .unwrap();
        // Made twice: the second is a no-op.
        init(git, root.path(), &name("org/lib"), home.path())
            .await
            .unwrap();
        std::fs::create_dir_all(root.path().join("plain/dir.git")).unwrap();
        std::fs::create_dir_all(root.path().join("Upper.git/objects")).unwrap();

        let found = scan(root.path()).unwrap();
        assert_eq!(
            found.into_iter().collect::<Vec<_>>(),
            [name("org/lib"), name("tool")]
        );
        assert!(contained(root.path(), &name("tool")));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlink_out_of_the_root_is_not_followed() {
        let root = tempfile::TempDir::new().unwrap();
        let outside = tempfile::TempDir::new().unwrap();
        let home = tempfile::TempDir::new().unwrap();
        init(
            Path::new("git"),
            outside.path(),
            &name("secret"),
            home.path(),
        )
        .await
        .unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("link")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.git"),
            root.path().join("secret.git"),
        )
        .unwrap();

        assert!(scan(root.path()).unwrap().is_empty());
        assert!(!contained(root.path(), &name("secret")));
    }
}
