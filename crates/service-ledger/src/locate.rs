//! The location of the server of an item. A client asks for the location
//! again before each dial. Thus if the server moves (to a new address, or
//! because another server takes over the item), the client finds the new
//! server on its next connection.

use core::{fmt, future::Future, pin::Pin};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use iroh::EndpointAddr;

use crate::{Service, Ticket};

/// The reason why the server was not found.
#[derive(Debug, thiserror::Error)]
pub enum LocateError {
    /// The source of locations could not be asked, for example because the
    /// local lotusd is down. A remembered location can stand in.
    #[error(transparent)]
    Unreachable(Box<dyn std::error::Error + Send + Sync>),
    /// The source answered that it knows no server for the item.
    #[error(transparent)]
    Refused(Box<dyn std::error::Error + Send + Sync>),
}

/// The result of [`Locate::locate`]. It is boxed, so that a client can hold
/// each type of locator as one type.
pub type Located<'a> = Pin<Box<dyn Future<Output = Result<EndpointAddr, LocateError>> + Send + 'a>>;

/// Finds the server that serves an item of `S`.
pub trait Locate<S: Service>: fmt::Debug + Send + Sync {
    /// The current address of the server that serves `name`.
    fn locate<'a>(&'a self, name: &'a S::Name) -> Located<'a>;
}

/// A fixed address: the address of the server at the time it was recorded,
/// as in a ticket.
impl<S: Service> Locate<S> for EndpointAddr {
    fn locate<'a>(&'a self, _: &'a S::Name) -> Located<'a> {
        Box::pin(core::future::ready(Ok(self.clone())))
    }
}

/// A locator that remembers the last location that `inner` gave for each
/// item, and gives it when `inner` cannot be asked. It never stands in for a
/// refusal: an item that the ledger no longer lists is not found.
///
/// With a directory, it also keeps each location in a file, as a ticket.
/// Thus a new process finds a server while lotusd is down.
#[derive(Debug)]
pub struct Cached<S: Service, L> {
    inner: L,
    dir: Option<PathBuf>,
    memory: Mutex<BTreeMap<S::Name, EndpointAddr>>,
}

impl<S: Service, L: Locate<S>> Cached<S, L> {
    /// Remembers what `inner` gives, in memory.
    pub fn new(inner: L) -> Self {
        Self {
            inner,
            dir: None,
            memory: Mutex::new(BTreeMap::new()),
        }
    }

    /// Also keeps each location in a file in `dir`.
    pub fn with_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dir = Some(dir.into());
        self
    }

    fn remember(&self, name: &S::Name, addr: &EndpointAddr) {
        self.memory
            .lock()
            .expect("no code panics while it holds the lock")
            .insert(name.clone(), addr.clone());
    }

    fn recall(&self, name: &S::Name) -> Option<EndpointAddr> {
        self.memory
            .lock()
            .expect("no code panics while it holds the lock")
            .get(name)
            .cloned()
    }

    async fn save(&self, name: &S::Name, addr: &EndpointAddr) {
        let Some(dir) = &self.dir else { return };
        let text = match Ticket::<S>::new(name.clone(), addr.clone()).encode() {
            Ok(text) => text,
            Err(error) => {
                tracing::debug!(%error, "this address has no ticket encoding");
                return;
            }
        };
        if let Err(error) = write_atomic(dir, &file_name(name.as_ref()), text.as_bytes()).await {
            tracing::warn!(%error, dir = %dir.display(), "caching the server's address");
        }
    }

    async fn load(&self, name: &S::Name) -> Option<EndpointAddr> {
        let path = self.dir.as_ref()?.join(file_name(name.as_ref()));
        let text = tokio::fs::read_to_string(&path).await.ok()?;
        match Ticket::<S>::decode(&text) {
            Ok(ticket) if ticket.name == *name => Some(ticket.server),
            Ok(_) | Err(_) => {
                tracing::warn!(path = %path.display(), "ignoring a cached address that does not read");
                None
            }
        }
    }
}

impl<S: Service, L: Locate<S>> Locate<S> for Cached<S, L> {
    fn locate<'a>(&'a self, name: &'a S::Name) -> Located<'a> {
        Box::pin(async move {
            match self.inner.locate(name).await {
                Ok(addr) => {
                    if self.recall(name).as_ref() != Some(&addr) {
                        self.save(name, &addr).await;
                    }
                    self.remember(name, &addr);
                    Ok(addr)
                }
                Err(LocateError::Unreachable(error)) => {
                    let remembered = match self.recall(name) {
                        Some(addr) => Some(addr),
                        None => self.load(name).await,
                    };
                    match remembered {
                        Some(addr) => {
                            tracing::warn!(%error, item = %name, "using the last known address of the server");
                            self.remember(name, &addr);
                            Ok(addr)
                        }
                        None => Err(LocateError::Unreachable(error)),
                    }
                }
                Err(refused) => Err(refused),
            }
        })
    }
}

/// The file that keeps the location of the item `name`: the name, with each
/// byte other than a lowercase letter, a digit, `-` or `_` as `%xx`.
fn file_name(name: &str) -> String {
    name.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => char::from(b).to_string(),
            _ => format!("%{b:02x}"),
        })
        .collect()
}

/// Writes `bytes` to `dir/name` through a temporary file and a rename, so a
/// reader never sees half a file.
async fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    tokio::fs::create_dir_all(dir).await?;
    let temp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    tokio::fs::write(&temp, bytes).await?;
    tokio::fs::rename(&temp, dir.join(name)).await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use iroh::SecretKey;

    use super::*;

    #[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
    struct Things;

    impl Service for Things {
        type Name = String;
        const NAMESPACE: &'static str = "things";
        const TICKET_PREFIX: &'static str = "thing1";
        const SERVER: &'static str = "thinger";
        const ITEM: &'static str = "thing";
    }

    /// A source that answers until it is switched off.
    #[derive(Debug, Default)]
    struct Flaky {
        down: AtomicBool,
        refuses: AtomicBool,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("down")]
    struct Down;

    impl Locate<Things> for &Flaky {
        fn locate<'a>(&'a self, _: &'a String) -> Located<'a> {
            Box::pin(async move {
                if self.refuses.load(Ordering::SeqCst) {
                    return Err(LocateError::Refused(Box::new(Down)));
                }
                match self.down.load(Ordering::SeqCst) {
                    true => Err(LocateError::Unreachable(Box::new(Down))),
                    false => Ok(addr()),
                }
            })
        }
    }

    fn addr() -> EndpointAddr {
        EndpointAddr::new(SecretKey::from_bytes(&[3; 32]).public())
    }

    #[tokio::test]
    async fn an_unreachable_source_gives_the_last_address() {
        let source = Flaky::default();
        let cached = Cached::<Things, _>::new(&source);
        let name = "a/b".to_owned();
        Locate::locate(&cached, &name).await.unwrap();
        source.down.store(true, Ordering::SeqCst);
        assert_eq!(Locate::locate(&cached, &name).await.unwrap(), addr());
        assert!(Locate::locate(&cached, &"other".to_owned()).await.is_err());
    }

    #[tokio::test]
    async fn a_refusal_is_never_covered() {
        let source = Flaky::default();
        let cached = Cached::<Things, _>::new(&source);
        let name = "a".to_owned();
        Locate::locate(&cached, &name).await.unwrap();
        source.refuses.store(true, Ordering::SeqCst);
        assert!(matches!(
            Locate::locate(&cached, &name).await,
            Err(LocateError::Refused(_))
        ));
    }

    #[tokio::test]
    async fn a_new_process_reads_the_cache_dir() {
        let dir = tempfile::TempDir::new().unwrap();
        let source = Flaky::default();
        let name = "org/repo".to_owned();
        Locate::locate(
            &Cached::<Things, _>::new(&source).with_dir(dir.path()),
            &name,
        )
        .await
        .unwrap();

        source.down.store(true, Ordering::SeqCst);
        let fresh = Cached::<Things, _>::new(&source).with_dir(dir.path());
        assert_eq!(Locate::locate(&fresh, &name).await.unwrap(), addr());
    }

    #[test]
    fn file_names_hold_no_separators() {
        assert_eq!(file_name("org/repo.x"), "org%2frepo%2ex");
    }
}
