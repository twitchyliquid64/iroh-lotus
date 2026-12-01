//! A web view onto volumes served by an iroh-lotus filer: `lotusfs` as
//! pages.
//!
//! The server is a filer client like any other — one endpoint, admitted
//! by its id — holding a [`Session`](filer_client::Session) per volume it
//! was given: by name, for the filer the local lotusd's ledger lists, or
//! by ticket, with no lotusd at all. Whoever reaches the page reads and
//! writes the volumes as this one client, so it listens on loopback unless
//! told otherwise.
//!
//! The pages are plain HTML over htmx, laid out as `lotusweb`'s are: a
//! sidebar of volumes beside a main pane walked like a file browser.
//!
//! - [`Place`] is a volume and a path down it, and how a URL spells one.
//! - `app` routes requests to the filer and renders what it answers.
//! - `raw` is a file's contents as a response, a byte range of it where
//!   asked, read from the filer as the browser takes it.
//! - `upload` writes the files of a form into a directory, each moved
//!   into place only once whole.
//! - `view` is the pages, as HTML; `frame` decides how much of one a
//!   request gets back.
//! - [`cli`] is the `lotusfsweb` command.

mod app;
pub use app::{DuplicateVolume, router};

pub mod cli;

mod error;
pub use error::Error;

mod frame;

mod place;
pub use place::Place;

mod raw;
mod upload;
pub use upload::PARTIAL_SUFFIX;

mod view;
