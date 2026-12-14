//! The ledger location that a request names, and how a URL spells it.

use core::fmt;

use axum::{
    extract::{FromRequestParts, Path},
    http::request::Parts,
};
use lotus_sdk::{NamespaceKey, Subkey, SubkeyPath};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use crate::Error;

/// The prefix of the URL for every ledger location.
const PREFIX: &str = "/ns/";

/// The map that contains the users of a namespace, one entry each: `auth.users`.
const AUTH_KEY: &str = "auth";
const USERS_KEY: &str = "users";

/// The characters to escape in a URL segment. These are the characters that a
/// path cannot contain unencoded, plus the brackets and quotes that a path uses
/// for indices and unusual keys. Thus a path is the same in a link and on the
/// command line.
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'\'')
    .add(b'+')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

/// A namespace, and optionally a path inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    key: NamespaceKey,
    path: Option<SubkeyPath>,
}

impl Location {
    /// The value at `path` in `key`. If `path` is `None`, the namespace itself.
    pub fn new(key: NamespaceKey, path: Option<SubkeyPath>) -> Self {
        Self { key, path }
    }

    /// The root of `key`.
    pub fn namespace(key: NamespaceKey) -> Self {
        Self::new(key, None)
    }

    pub fn key(&self) -> &NamespaceKey {
        &self.key
    }

    pub fn path(&self) -> Option<&SubkeyPath> {
        self.path.as_ref()
    }

    /// Whether this is the namespace itself, not a location inside it.
    pub fn is_root(&self) -> bool {
        self.path.is_none()
    }

    /// The path as steps. It is empty at the root of a namespace.
    pub fn segments(&self) -> &[Subkey] {
        self.path.as_ref().map_or(&[], |path| path.as_ref())
    }

    /// The URL that shows this location.
    pub fn url(&self) -> String {
        let key = utf8_percent_encode(self.key.as_ref(), SEGMENT);
        match &self.path {
            None => format!("{PREFIX}{key}"),
            Some(path) => {
                let path = path.to_string();
                let path = utf8_percent_encode(&path, SEGMENT);
                format!("{PREFIX}{key}/{path}")
            }
        }
    }

    /// The location one level below, at `subkey`.
    pub fn child(&self, subkey: Subkey) -> Self {
        let segments = self.segments().iter().cloned().chain([subkey]).collect();
        Self::new(self.key.clone(), Some(nonempty(segments)))
    }

    /// The location one level above. `None` at the root of a namespace,
    /// because the level above is the whole ledger.
    pub fn parent(&self) -> Option<Self> {
        let segments = self.segments();
        match segments.split_last() {
            None => None,
            Some((_, [])) => Some(Self::namespace(self.key.clone())),
            Some((_, rest)) => Some(Self::new(self.key.clone(), Some(nonempty(rest.to_vec())))),
        }
    }

    /// The breadcrumb trail to this location: the namespace, then one location
    /// per segment. The last location is this one.
    pub fn crumbs(&self) -> impl Iterator<Item = Location> + '_ {
        let root = Self::namespace(self.key.clone());
        let inner = (1..=self.segments().len()).map(move |len| {
            Self::new(
                self.key.clone(),
                Some(nonempty(self.segments()[..len].to_vec())),
            )
        });
        std::iter::once(root).chain(inner)
    }

    /// The key of this entry, if the last step is into a map. `None` for an
    /// array item or the root of a namespace. A map entry can be renamed: its
    /// value moves to a sibling key.
    pub fn map_key(&self) -> Option<&str> {
        match self.segments().last()? {
            Subkey::Key(key) => Some(key),
            Subkey::Index(_) => None,
        }
    }

    /// The user of this entry, if the entry is directly in the `auth.users`
    /// map of the namespace: `auth.users.<user>`.
    pub fn auth_user(&self) -> Option<&str> {
        match self.segments() {
            [Subkey::Key(auth), Subkey::Key(users), Subkey::Key(user)]
                if auth == AUTH_KEY && users == USERS_KEY =>
            {
                Some(user)
            }
            _ => None,
        }
    }

    /// The last step, as a breadcrumb shows it: the final segment, or the
    /// namespace at its root.
    pub fn name(&self) -> String {
        self.segments()
            .last()
            .map_or_else(|| self.key.to_string(), ToString::to_string)
    }
}

/// A path from segments that contain at least one segment.
fn nonempty(segments: Vec<Subkey>) -> SubkeyPath {
    SubkeyPath::try_new(segments).expect("built from at least one segment")
}

impl fmt::Display for Location {
    /// The namespace, then the path as `lotusctl` writes it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            None => write!(f, "{}", self.key),
            Some(path) => write!(f, "{} › {path}", self.key),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Location {
    type Rejection = Error;

    /// Read from the `{key}` and optional `{*path}` route captures.
    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Path(captures) = Path::<Vec<(String, String)>>::from_request_parts(parts, state)
            .await
            .map_err(|e| Error::BadRequest(e.body_text()))?;
        let capture = |name| {
            captures
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, value)| value.as_str())
        };

        let key = capture("key")
            .ok_or_else(|| Error::BadRequest("the route names no namespace".into()))
            .and_then(|key| {
                NamespaceKey::try_new(key)
                    .map_err(|e| Error::BadRequest(format!("`{key}` is not a namespace: {e}")))
            })?;
        let path = capture("path")
            .map(|path| {
                path.parse()
                    .map_err(|e| Error::BadRequest(format!("`{path}` is not a path: {e}")))
            })
            .transpose()?;
        Ok(Self::new(key, path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(key: &str, path: &str) -> Location {
        Location::new(
            NamespaceKey::try_new(key).unwrap(),
            Some(path.parse().unwrap()),
        )
    }

    fn root(key: &str) -> Location {
        Location::namespace(NamespaceKey::try_new(key).unwrap())
    }

    #[test]
    fn the_url_spells_the_path_as_the_cli_does() {
        assert_eq!(root("cfg").url(), "/ns/cfg");
        assert_eq!(
            at("cfg", "servers[0].host").url(),
            "/ns/cfg/servers%5B0%5D.host"
        );
        assert_eq!(at("cfg", "['a.b']").url(), "/ns/cfg/%5B%27a.b%27%5D");
        assert_eq!(at("cfg", "a b").url(), "/ns/cfg/a%20b");
        assert_eq!(root("a/b").url(), "/ns/a%2Fb");
    }

    #[test]
    fn a_child_extends_the_path_and_a_parent_shortens_it() {
        let servers = root("cfg").child(Subkey::Key("servers".into()));
        assert_eq!(servers, at("cfg", "servers"));
        assert_eq!(servers.child(Subkey::Index(0)), at("cfg", "servers[0]"));

        assert_eq!(at("cfg", "servers[0]").parent(), Some(at("cfg", "servers")));
        assert_eq!(at("cfg", "servers").parent(), Some(root("cfg")));
        assert_eq!(root("cfg").parent(), None);
    }

    #[test]
    fn crumbs_walk_from_the_namespace_to_here() {
        let crumbs: Vec<_> = at("cfg", "servers[0].host").crumbs().collect();
        assert_eq!(
            crumbs,
            [
                root("cfg"),
                at("cfg", "servers"),
                at("cfg", "servers[0]"),
                at("cfg", "servers[0].host"),
            ]
        );
        assert_eq!(root("cfg").crumbs().collect::<Vec<_>>(), [root("cfg")]);
    }

    #[test]
    fn only_a_step_into_a_map_is_a_key() {
        assert_eq!(at("cfg", "servers[0].host").map_key(), Some("host"));
        assert_eq!(at("cfg", "['a.b']").map_key(), Some("a.b"));
        assert_eq!(at("cfg", "servers[0]").map_key(), None);
        assert_eq!(root("cfg").map_key(), None);
    }

    #[test]
    fn only_an_entry_of_the_auth_users_map_is_a_user() {
        assert_eq!(at("blue", "auth.users.alice").auth_user(), Some("alice"));
        assert_eq!(at("blue", "auth.users").auth_user(), None);
        assert_eq!(at("blue", "auth.alice").auth_user(), None);
        assert_eq!(at("blue", "auth.users.alice.password").auth_user(), None);
        assert_eq!(at("blue", "x.auth.users.alice").auth_user(), None);
        assert_eq!(at("blue", "auth.users[0]").auth_user(), None);
        assert_eq!(root("blue").auth_user(), None);
    }

    #[test]
    fn the_name_is_the_last_step() {
        assert_eq!(root("cfg").name(), "cfg");
        assert_eq!(at("cfg", "servers[0]").name(), "[0]");
        assert_eq!(at("cfg", "servers[0].host").name(), "host");
    }
}
