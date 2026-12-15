//! The reports that a command prints about its actions. A report is text for
//! a person, or, with `--json`, one JSON value on one line for a program.

use std::{
    fmt,
    io::{self, Write},
    str::FromStr,
};

use chrono::{DateTime, Utc};
use data_encoding::BASE64;
use filer_ledger::Enrolled;
use filer_proto::{
    Mode, VolumeName,
    fs::{Attr, Errno, Kind, Time},
};
use serde::{Serialize, Serializer};

/// The format in which a command prints its reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
}

/// A report from a command, which it can print in either format.
pub trait Report: Serialize {
    /// Writes the report as text for a person. For most changes, it writes nothing.
    fn text(&self, out: &mut dyn Write) -> io::Result<()>;
}

/// Writes `report` to `out` in `format`.
pub fn emit(out: &mut impl Write, format: Format, report: &impl Report) -> io::Result<()> {
    match format {
        Format::Text => report.text(out),
        Format::Json => json(out, report),
    }
}

/// Writes `value` to `out` as one line of JSON.
pub fn json(out: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    writeln!(out)
}

/// Permission bits, with a maximum of `7777`, written in octal as `chmod`
/// accepts them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Perms(u32);

impl Perms {
    /// The bits as a mode.
    pub fn bits(self) -> u32 {
        self.0
    }
}

impl From<&Attr> for Perms {
    fn from(attr: &Attr) -> Self {
        Self(attr.mode & 0o7777)
    }
}

/// The reason that a mode could not be parsed.
#[derive(Debug, thiserror::Error)]
#[error("`{0}` is not a mode: octal digits, 7777 at most")]
pub struct PermsError(String);

impl FromStr for Perms {
    type Err = PermsError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let digits = text.strip_prefix("0o").unwrap_or(text);
        // `from_str_radix` also accepts a leading sign.
        Some(digits)
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| matches!(b, b'0'..=b'7')))
            .and_then(|digits| u32::from_str_radix(digits, 8).ok())
            .filter(|bits| *bits <= 0o7777)
            .map(Perms)
            .ok_or_else(|| PermsError(text.to_owned()))
    }
}

impl fmt::Display for Perms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04o}", self.0)
    }
}

impl Serialize for Perms {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// The attributes of a node that the filer sent. A time outside the range of
/// chrono is `null`.
#[derive(Debug, Serialize)]
pub struct Node {
    pub kind: Kind,
    pub size: u64,
    pub mode: Perms,
    pub nlink: u32,
    pub atime: Option<DateTime<Utc>>,
    pub mtime: Option<DateTime<Utc>>,
    pub ctime: Option<DateTime<Utc>>,
}

fn when(time: Time) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(time.secs, time.nanos)
}

impl From<&Attr> for Node {
    fn from(attr: &Attr) -> Self {
        Self {
            kind: attr.kind,
            size: attr.size,
            mode: attr.into(),
            nlink: attr.nlink,
            atime: when(attr.atime),
            mtime: when(attr.mtime),
            ctime: when(attr.ctime),
        }
    }
}

/// One line of a listing.
#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    #[serde(flatten)]
    pub node: Node,
}

/// The result of `ls`: the entries of a directory, or the one file that was named.
#[derive(Debug, Serialize)]
#[serde(transparent)]
pub struct Listing(pub Vec<Entry>);

impl Report for Listing {
    fn text(&self, out: &mut dyn Write) -> io::Result<()> {
        self.0.iter().try_for_each(|Entry { name, node }| {
            let kind = match node.kind {
                Kind::File => '-',
                Kind::Dir => 'd',
                Kind::Symlink => 'l',
            };
            writeln!(out, "{kind}{} {:>12} {name}", node.mode, node.size)
        })
    }
}

/// A node after a command changed it, for example the file that `put` wrote or
/// the node that `chmod` changed.
#[derive(Debug, Serialize)]
pub struct At {
    pub path: String,
    #[serde(flatten)]
    pub node: Node,
}

impl Report for At {
    fn text(&self, _: &mut dyn Write) -> io::Result<()> {
        Ok(())
    }
}

/// The directory that `mkdir` got as its argument, and whether `mkdir` created it.
#[derive(Debug, Serialize)]
pub struct Made {
    pub path: String,
    pub created: bool,
    #[serde(flatten)]
    pub node: Node,
}

impl Report for Made {
    fn text(&self, _: &mut dyn Write) -> io::Result<()> {
        Ok(())
    }
}

/// The action that `put --from` did on a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Sent the file. The filer had different contents, or no file.
    Wrote,
    /// Set the mode and modification time. The filer already had the contents.
    Touched,
    /// No action. The filer already had the file as it is.
    Kept,
}

/// A file after `put --from` completed its action on it.
#[derive(Debug, Serialize)]
pub struct Pushed {
    pub path: String,
    pub action: Action,
    #[serde(flatten)]
    pub node: Node,
}

/// One step of `put --from`, printed when it occurs: a file is complete, a
/// directory is created, or a node is removed. The text format does not
/// print the files that were not written.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Step {
    File(Pushed),
    Made(Made),
    Removed(Removed),
}

impl Report for Step {
    fn text(&self, out: &mut dyn Write) -> io::Result<()> {
        match self {
            Step::File(Pushed {
                path,
                action: Action::Wrote,
                ..
            }) => writeln!(out, "{path}"),
            Step::File(_) => Ok(()),
            Step::Made(made) => writeln!(out, "{}/", made.path.trim_end_matches('/')),
            Step::Removed(Removed { removed }) => writeln!(out, "removed {removed}"),
        }
    }
}

/// The node that `rm` or `rmdir` removed.
#[derive(Debug, Serialize)]
pub struct Removed {
    pub removed: String,
}

impl Report for Removed {
    fn text(&self, _: &mut dyn Write) -> io::Result<()> {
        Ok(())
    }
}

/// The contents of a file, as `cat --json` prints them. Contents that are
/// UTF-8 are printed as text. Other contents are printed as base64.
#[derive(Debug, Serialize)]
#[serde(tag = "encoding", content = "content", rename_all = "snake_case")]
pub enum Content {
    Utf8(String),
    Base64(String),
}

impl From<Vec<u8>> for Content {
    fn from(bytes: Vec<u8>) -> Self {
        String::from_utf8(bytes).map_or_else(
            |e| Content::Base64(BASE64.encode(e.as_bytes())),
            Content::Utf8,
        )
    }
}

/// The output of `cat --json`: the file and its contents.
#[derive(Debug, Serialize)]
pub struct Contents {
    pub path: String,
    #[serde(flatten)]
    pub node: Node,
    #[serde(flatten)]
    pub content: Content,
}

/// The endpoint id of this client, as `id` prints it.
#[derive(Debug, Serialize)]
pub struct Identity {
    pub endpoint_id: String,
}

impl Report for Identity {
    fn text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "{}", self.endpoint_id)
    }
}

/// The ticket of a volume, as `ticket` prints it.
#[derive(Debug, Serialize)]
pub struct TicketFor {
    pub volume: VolumeName,
    pub ticket: String,
}

impl Report for TicketFor {
    fn text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "{}", self.ticket)
    }
}

/// The result of `enroll`.
#[derive(Debug)]
pub struct Enrollment {
    pub volume: VolumeName,
    pub enrolled: Enrolled,
}

impl Serialize for Enrollment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Shape<'a> {
            volume: &'a VolumeName,
            outcome: &'static str,
            names: Vec<&'a str>,
            mode: String,
        }
        let (outcome, names, mode) = match &self.enrolled {
            Enrolled::Added { name, mode } => ("added", vec![name.as_ref()], mode),
            Enrolled::Changed { names, mode } => ("changed", strs(names), mode),
            Enrolled::Unchanged { names, mode } => ("unchanged", strs(names), mode),
        };
        Shape {
            volume: &self.volume,
            outcome,
            names,
            mode: filer_ledger::mode_value(*mode),
        }
        .serialize(serializer)
    }
}

fn strs(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

impl Report for Enrollment {
    fn text(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "{}: {}", self.volume, self.enrolled)
    }
}

/// A mount that is in place. `mount --json` reports it when the mount is in place.
// Mounting is built only for Linux.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Serialize)]
pub struct Mounted<'a> {
    pub volume: &'a VolumeName,
    pub mountpoint: &'a std::path::Path,
    pub mode: String,
}

impl<'a> Mounted<'a> {
    // Mounting is built only for Linux.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn new(volume: &'a VolumeName, mountpoint: &'a std::path::Path, mode: Mode) -> Self {
        Self {
            volume,
            mountpoint,
            mode: filer_ledger::mode_value(mode),
        }
    }
}

/// A failure, as a command with `--json` reports it on standard error.
#[derive(Debug, Serialize)]
pub struct Failure {
    pub error: String,
    pub causes: Vec<String>,
    /// The error that the filer sent if it refused the operation.
    pub errno: Option<Errno>,
}

impl Failure {
    pub fn new(error: &(dyn std::error::Error + 'static), errno: Option<Errno>) -> Self {
        Self {
            error: error.to_string(),
            causes: std::iter::successors(error.source(), |e| e.source())
                .map(ToString::to_string)
                .collect(),
            errno,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mode_is_octal_up_to_7777() {
        let bits = |text: &str| text.parse::<Perms>().ok().map(Perms::bits);
        assert_eq!(bits("644"), Some(0o644));
        assert_eq!(bits("0755"), Some(0o755));
        assert_eq!(bits("0o4750"), Some(0o4750));
        assert_eq!(bits("7777"), Some(0o7777));
        for refused in ["", "0o", "8", "+644", "-1", "17777", "u+x", "0x1ff"] {
            assert_eq!(bits(refused), None, "{refused}");
        }
    }

    #[test]
    fn contents_are_text_where_they_can_be() {
        let value = |bytes: &[u8]| serde_json::to_value(Content::from(bytes.to_vec())).unwrap();
        assert_eq!(
            value(b"hello\n"),
            serde_json::json!({"encoding": "utf8", "content": "hello\n"})
        );
        assert_eq!(
            value(&[0xff, 0x00]),
            serde_json::json!({"encoding": "base64", "content": "/wA="})
        );
    }
}
