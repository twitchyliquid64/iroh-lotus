//! A web view of volumes that an iroh-lotus filer serves. It shows `lotusfs`
//! as web pages.
//!
//! The server is a usual filer client: it has one endpoint, and the filer
//! admits it by its endpoint id. It holds one [`Session`](filer_client::Session)
//! for each volume that it gets. A volume is given in one of two ways:
//!  - By name. The server finds the filer in the ledger of the local lotusd.
//!  - By ticket. No lotusd is necessary.
//!
//! All users of the page read and write the volumes as this one client.
//! Thus the server listens on loopback by default.
//!
//! The pages are plain HTML over htmx, with the same layout as `lotusweb`: a
//! sidebar of volumes next to a main pane. The user moves through the main
//! pane as in a file browser.
//!
//! - [`Place`] is a volume and a path in it. It also gives the URL form of the path.
//! - `app` routes requests to the filer and renders the replies.
//! - `raw` sends the contents of a file as a response, or a byte range of the
//!   contents if the request asks for one. It reads from the filer only as fast
//!   as the browser receives the data.
//! - `upload` writes the files of a form into a directory. It moves each file
//!   into its final location only when the file is complete.
//! - `view` contains the pages, as HTML. `frame` decides how much of a page
//!   a request gets.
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
