//! The location on a volume that a request points to, and the URL form of
//! that location.
//!
//! The URL of a place is `/v/<volume>/<path>`, with each name of the path
//! percent-encoded. The extractor validates the URL into `Name`s at the
//! boundary. A `Name` cannot be `.` or `..`, so such a URL gives a 400 and
//! no request can go above the root of the volume.

use core::fmt;

use axum::{
    extract::{FromRequestParts, Path},
    http::request::Parts,
};
use filer_client::proto::{VolumeName, fs::Name};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};

use crate::Error;

/// The start of the URL of each page about a place.
const PAGE_PREFIX: &str = "/v";

/// The start of the URL of the contents of each file.
pub const RAW_PREFIX: &str = "/raw";

/// The query key that opens the page of a file in the editor.
pub const EDIT_QUERY: &str = "edit";

/// The characters to escape in a URL segment: the characters that a path
/// cannot contain without encoding.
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

/// A volume, and the names on the path down from its root. The root itself
/// has no names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    volume: VolumeName,
    names: Vec<Name>,
}

impl Place {
    /// The node at the end of `names` on `volume`.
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

    /// The names on the path from the root of the volume to this place.
    pub fn names(&self) -> &[Name] {
        &self.names
    }

    /// Whether this is the root of the volume, and not a node in it.
    pub fn is_root(&self) -> bool {
        self.names.is_empty()
    }

    /// The URL of the page about this place.
    pub fn url(&self) -> String {
        self.under(PAGE_PREFIX)
    }

    /// The URL of the editor of the file at this place.
    pub fn edit_url(&self) -> String {
        format!("{}?{EDIT_QUERY}", self.url())
    }

    /// The URL from which the browser gets the contents of the file at this
    /// place.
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

    /// The place one level down, at `name`.
    pub fn child(&self, name: Name) -> Self {
        let names = self.names.iter().cloned().chain([name]).collect();
        Self::new(self.volume.clone(), names)
    }

    /// The directory that contains this place, and the name of this place
    /// in it. `None` at the root of the volume.
    pub fn split(&self) -> Option<(Self, &Name)> {
        self.names
            .split_last()
            .map(|(name, leading)| (Self::new(self.volume.clone(), leading.to_vec()), name))
    }

    /// The path to this place: the root of the volume, then one place for
    /// each name. The last place is this one.
    pub fn crumbs(&self) -> impl Iterator<Item = Place> + '_ {
        (0..=self.names.len()).map(|len| Self::new(self.volume.clone(), self.names[..len].to_vec()))
    }

    /// The label of this place as a crumb: the last name, or the volume name
    /// at the root.
    pub fn name(&self) -> &str {
        self.names
            .last()
            .map_or(self.volume.as_str(), |name| name.as_str())
    }
}

impl fmt::Display for Place {
    /// The volume, then the path in the format that `lotusfs` accepts.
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

    /// Reads the place from the `{volume}` capture and the optional `{*path}`
    /// capture of the route. Skips empty segments, as `lotusfs` does.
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
        assert_eq!(at("scratch", &["a b"]).edit_url(), "/v/scratch/a%20b?edit");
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
