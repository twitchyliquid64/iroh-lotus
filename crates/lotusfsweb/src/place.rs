//! Where on a volume a request points, and how that is spelled in a URL.

use core::fmt;

use axum::{
    extract::{FromRequestParts, Path},
    http::request::Parts,
};
use filer_client::proto::{VolumeName, fs::Name};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use crate::Error;

/// Where the URL of every page about a place begins.
const PAGE_PREFIX: &str = "/v";

/// Where the URL of every file's contents begins.
pub const RAW_PREFIX: &str = "/raw";

/// What is escaped in a URL segment: what cannot sit in a path unencoded.
pub const SEGMENT: &AsciiSet = &CONTROLS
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

/// A volume, and the names leading down from its root: none for the root
/// itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    volume: VolumeName,
    names: Vec<Name>,
}

impl Place {
    /// The node `names` lead to on `volume`.
    pub fn new(volume: VolumeName, names: Vec<Name>) -> Self {
        Self { volume, names }
    }

    /// The root of `volume`.
    pub fn root(volume: VolumeName) -> Self {
        Self::new(volume, Vec::new())
    }

    pub fn volume(&self) -> &VolumeName {
        &self.volume
    }

    /// The names leading here from the volume's root.
    pub fn names(&self) -> &[Name] {
        &self.names
    }

    /// Whether this is the volume's root rather than something in it.
    pub fn is_root(&self) -> bool {
        self.names.is_empty()
    }

    /// The URL the page about this place is at.
    pub fn url(&self) -> String {
        self.under(PAGE_PREFIX)
    }

    /// The URL the contents of the file here are fetched from.
    pub fn raw_url(&self) -> String {
        self.under(RAW_PREFIX)
    }

    fn under(&self, prefix: &str) -> String {
        self.names
            .iter()
            .fold(format!("{prefix}/{}", self.volume), |url, name| {
                format!("{url}/{}", utf8_percent_encode(name.as_str(), SEGMENT))
            })
    }

    /// One level down, at `name`.
    pub fn child(&self, name: Name) -> Self {
        let names = self.names.iter().cloned().chain([name]).collect();
        Self::new(self.volume.clone(), names)
    }

    /// The directory this is in, and the name it has there; `None` at the
    /// volume's root.
    pub fn split(&self) -> Option<(Self, &Name)> {
        self.names
            .split_last()
            .map(|(name, leading)| (Self::new(self.volume.clone(), leading.to_vec()), name))
    }

    /// The way here: the volume's root, then one place per name, ending on
    /// this one.
    pub fn crumbs(&self) -> impl Iterator<Item = Place> + '_ {
        (0..=self.names.len()).map(|len| Self::new(self.volume.clone(), self.names[..len].to_vec()))
    }

    /// The last step here, as a crumb reads: the final name, or the volume
    /// at its root.
    pub fn name(&self) -> &str {
        self.names
            .last()
            .map_or(self.volume.as_str(), |name| name.as_str())
    }
}

impl fmt::Display for Place {
    /// The volume, then the path as `lotusfs` takes one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:/", self.volume)?;
        self.names.iter().enumerate().try_for_each(|(i, name)| {
            let sep = if i == 0 { "" } else { "/" };
            write!(f, "{sep}{name}")
        })
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Place {
    type Rejection = Error;

    /// Read from the `{volume}` and optional `{*path}` route captures.
    /// Empty segments are skipped, as `lotusfs` skips them.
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

        let volume = capture("volume")
            .ok_or_else(|| Error::BadRequest("the route names no volume".into()))
            .and_then(|volume| {
                VolumeName::try_new(volume)
                    .map_err(|_| Error::BadRequest(format!("`{volume}` is not a volume's name")))
            })?;
        let names = capture("path")
            .unwrap_or_default()
            .split('/')
            .filter(|segment| !segment.is_empty())
            .map(|segment| {
                Name::try_new(segment)
                    .map_err(|_| Error::BadRequest(format!("`{segment}` is not a file's name")))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self::new(volume, names))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(volume: &str, path: &[&str]) -> Place {
        Place::new(
            VolumeName::try_new(volume).unwrap(),
            path.iter()
                .map(|name| Name::try_new(*name).unwrap())
                .collect(),
        )
    }

    #[test]
    fn the_url_escapes_each_name_and_keeps_the_slashes() {
        assert_eq!(at("scratch", &[]).url(), "/v/scratch");
        assert_eq!(
            at("scratch", &["docs", "a.txt"]).url(),
            "/v/scratch/docs/a.txt"
        );
        assert_eq!(
            at("scratch", &["50% off?", "a b#c"]).url(),
            "/v/scratch/50%25%20off%3F/a%20b%23c"
        );
        assert_eq!(at("scratch", &["a.bin"]).raw_url(), "/raw/scratch/a.bin");
    }

    #[test]
    fn a_child_adds_a_name_and_a_split_takes_it_back() {
        let docs = at("scratch", &[]).child(Name::try_new("docs").unwrap());
        assert_eq!(docs, at("scratch", &["docs"]));
        let (parent, name) = docs.split().unwrap();
        assert_eq!(parent, at("scratch", &[]));
        assert_eq!(name.as_str(), "docs");
        assert!(at("scratch", &[]).split().is_none());
    }

    #[test]
    fn crumbs_walk_from_the_root_to_here() {
        let crumbs: Vec<_> = at("scratch", &["a", "b"]).crumbs().collect();
        assert_eq!(
            crumbs,
            [
                at("scratch", &[]),
                at("scratch", &["a"]),
                at("scratch", &["a", "b"])
            ]
        );
    }

    #[test]
    fn it_reads_as_a_volume_and_a_path() {
        assert_eq!(at("scratch", &[]).to_string(), "scratch:/");
        assert_eq!(at("scratch", &["a", "b"]).to_string(), "scratch:/a/b");
        assert_eq!(at("scratch", &["a", "b"]).name(), "b");
        assert_eq!(at("scratch", &[]).name(), "scratch");
    }
}
