//! The text editor: a file as the text of a form, and that text back as the
//! file.
//!
//! The editor opens a file of at most [`EDIT_MAX`] bytes that is UTF-8 and
//! contains no NUL. A save replaces the file as an upload does
//! ([`upload::replace`](crate::upload::replace)), so a save that stops does
//! not change the file.
//!
//! The form carries the version of the file that the editor opened (`was`,
//! the ETag of the file). A save of a file that changed after that is
//! refused, and the editor shows the text again with the current version.
//! A second save then replaces the file. The check and the write are two
//! operations, so a write by another client between them is lost.
//!
//! A browser sends the line ends of a text area as CRLF, and a script can
//! send them as LF. Thus the form also carries the line ends of the file
//! ([`Endings`]), and the save writes the text with those line ends. A lone
//! CR does not survive an edit.

use filer_client::{
    Session,
    proto::fs::{Attr, Errno, MAX_IO_LEN, Read, Request},
};
use serde::Deserialize;

use crate::{Error, Place};

/// The largest file that the editor opens or saves. The editor reads the
/// file in one request.
pub const EDIT_MAX: u64 = MAX_IO_LEN as u64;

/// The form fields of the editor.
pub const CONTENTS: &str = "contents";
pub const WAS: &str = "was";
pub const ENDINGS: &str = "endings";

/// The line ends of a text file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Endings {
    Lf,
    Crlf,
}

impl Endings {
    /// The line ends of `text`. A file with one CRLF is a CRLF file.
    pub fn of(text: &str) -> Self {
        if text.contains("\r\n") {
            Endings::Crlf
        } else {
            Endings::Lf
        }
    }

    /// The value of the form field.
    pub fn as_str(self) -> &'static str {
        match self {
            Endings::Lf => "lf",
            Endings::Crlf => "crlf",
        }
    }

    /// `text` from a form, with these line ends.
    pub fn apply(self, text: &str) -> String {
        let lf = text.replace("\r\n", "\n");
        match self {
            Endings::Lf => lf,
            Endings::Crlf => lf.replace('\n', "\r\n"),
        }
    }
}

/// The text in an editor, and the version of the file that it replaces.
#[derive(Debug, Deserialize)]
pub struct Draft {
    pub contents: String,
    /// The ETag of the file when the editor opened it. Empty if no file was
    /// there.
    pub was: String,
    pub endings: Endings,
}

impl Draft {
    /// The editor for the file at `attr`, with the text `contents`.
    pub fn opened(attr: &Attr, contents: String) -> Self {
        Self {
            endings: Endings::of(&contents),
            was: version(Some(attr)),
            contents,
        }
    }
}

/// The version of a file that a save compares, or of no file.
pub fn version(attr: Option<&Attr>) -> String {
    attr.map(crate::raw::etag).unwrap_or_default()
}

/// The contents of the file `attr` at `place`, as text.
pub async fn read(session: &Session, place: &Place, attr: &Attr) -> Result<String, Error> {
    if attr.size > EDIT_MAX {
        return Err(Error::Invalid(format!(
            "{place} is larger than {}, the most that the editor opens",
            crate::view::size(EDIT_MAX)
        )));
    }
    if attr.size == 0 {
        return Ok(String::new());
    }
    let data = session
        .data(Request::Read(Read {
            node: attr.node,
            offset: 0,
            len: MAX_IO_LEN,
        }))
        .await?;
    // A short read would save as a cut file.
    if data.len() as u64 != attr.size {
        return Err(Error::Filer(filer_client::Error::Op(Errno::Stale)));
    }
    String::from_utf8(data.into_vec())
        .ok()
        .filter(|text| !text.contains('\0'))
        .ok_or_else(|| Error::Invalid(format!("{place} is not text, so the editor cannot open it")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_save_keeps_the_line_ends_of_the_file() {
        // A browser sends CRLF; a script can send LF.
        for sent in ["a\r\nb\r\n", "a\nb\n"] {
            assert_eq!(Endings::Lf.apply(sent), "a\nb\n");
            assert_eq!(Endings::Crlf.apply(sent), "a\r\nb\r\n");
        }
        assert_eq!(Endings::of("a\nb\r\n"), Endings::Crlf);
        assert_eq!(Endings::of("a\nb\n"), Endings::Lf);
    }
}
