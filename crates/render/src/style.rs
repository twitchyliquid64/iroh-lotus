//! Whether a rendering uses colour, and the colour of each part.

use core::fmt;
use std::io::IsTerminal;

/// When a rendering uses colour.
///
/// The `clap` feature makes this a `--color` argument's value type.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum ColorChoice {
    /// Colour the output only if it is a terminal.
    #[default]
    Auto,
    /// Colour all output, also a pipe, a file or a test.
    Always,
    /// Never colour.
    Never,
}

impl ColorChoice {
    /// Returns the palette that this choice gives for `out`.
    ///
    /// `Auto` also obeys [`NO_COLOR`](https://no-color.org). If the caller
    /// sets it, the output has no colour, also on a terminal.
    pub fn palette(self, out: &impl IsTerminal) -> Palette {
        match self {
            ColorChoice::Always => Palette::Ansi,
            ColorChoice::Never => Palette::Plain,
            ColorChoice::Auto => {
                match out.is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                {
                    true => Palette::Ansi,
                    false => Palette::Plain,
                }
            }
        }
    }
}

/// The colours that a rendering uses, or no colours.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub enum Palette {
    /// Text with no escape sequences in it.
    #[default]
    Plain,
    /// The ANSI colours of a terminal.
    Ansi,
}

impl Palette {
    /// Wraps `value` in `style`. When the palette is plain, it does not wrap `value`.
    pub(crate) fn paint<T: fmt::Display>(self, style: Style, value: T) -> Painted<T> {
        Painted {
            value,
            sgr: match self {
                Palette::Plain => None,
                Palette::Ansi => Some(style.sgr()),
            },
        }
    }
}

/// The meaning of a part of a rendering. The meaning sets the colour, so a
/// caller never names a colour.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum Style {
    /// The line above a chain that tells what the chain is.
    Header,
    /// An envelope digest.
    Digest,
    /// A field's label.
    Label,
    /// The name of a namespace.
    Namespace,
    /// A path into the value of a namespace.
    Path,
    /// The role of an envelope: `root` or `head`.
    Mark,
    /// Signatures that all verified.
    Good,
    /// Signatures that are not checked yet.
    Unknown,
    /// Signatures that failed to verify.
    Bad,
    /// An empty field.
    Absent,
}

impl Style {
    /// The SGR parameters this style sets.
    fn sgr(self) -> &'static str {
        match self {
            Style::Header => "1",
            Style::Digest => "36",
            Style::Label => "2",
            Style::Namespace => "35",
            Style::Path => "34",
            Style::Mark => "1;33",
            Style::Good => "32",
            Style::Unknown => "33",
            Style::Bad => "1;31",
            Style::Absent => "2",
        }
    }
}

/// A value with a style. The style is applied when the value is written.
pub(crate) struct Painted<T> {
    value: T,
    /// The SGR parameters to set, or `None` to write the value without a style.
    sgr: Option<&'static str>,
}

impl<T: fmt::Display> fmt::Display for Painted<T> {
    /// Resets the style and does not restore a previous style. Styles do not
    /// nest here, so a reset cannot remove an outer style.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.sgr {
            Some(sgr) => write!(f, "\x1b[{sgr}m{}\x1b[0m", self.value),
            None => self.value.fmt(f),
        }
    }
}
