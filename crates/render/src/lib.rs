//! Renders an envelope as text for a person to read.
//!
//! All code that prints envelopes uses this one rendering. The daemon shows
//! envelopes from its disk, and the CLI shows envelopes it gets over the
//! control socket. The two must show an envelope in the same way.
//!
//! There is one format: a stanza for each envelope. The stanza also shows a
//! preview of the value that the message writes. The preview has a fixed
//! width and a fixed budget of lines, and the part that does not fit is
//! elided.
//!
//! The caller builds a [`Render`] with the context that it has: the digests
//! to mark, the source of the envelopes, and whether to colour them. The
//! [`Render`] then writes stanzas into any [`fmt::Write`](core::fmt::Write).

mod envelope;
pub use envelope::{Entry, Render};

mod style;
pub use style::{ColorChoice, Palette};

mod value;
