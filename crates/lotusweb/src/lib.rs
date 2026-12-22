//! A web view onto a running lotusd. It shows and edits the values in the ledger.
//!
//! The page has a sidebar of namespaces and a main pane. The user moves through
//! the main pane as in a file browser:
//!  - A namespace opens at its root.
//!  - Each map key and array index is a link to the level below.
//!  - Breadcrumbs link back to the levels above.
//!
//! The user edits a leaf as JSON in place. The user can add entries to a
//! container, replace it whole, or delete it. The user can rename any entry of
//! a map: the entry moves to a sibling key and its value does not change. The
//! page knows from the location alone if this is possible, because the last
//! step of a path is a key or an index. An entry of a user in the `auth.users`
//! map of a namespace (`auth.users.<user>`) also has a password form. The page
//! writes the argon2id hash of the password to `auth.users.<user>.password`.
//!
//! If `_lotus_schema` contains a schema for the namespace, the pages use it:
//!  - A location shows what its schema declares for it: type, restrictions
//!    and description.
//!  - A struct lists all the fields that it declares, set or not set.
//!  - The forms are typed: they show one input per value, not a JSON editor.
//!
//! The ledger still checks every write.
//!
//! The pages are plain HTML over [htmx](https://htmx.org) 4. The htmx build is
//! vendored in `static/`, and the server embeds it. Each link and form fetches
//! only the main pane and swaps it in. The sidebar is sent out of band with
//! it, so the namespace list and the head are always current. For a plain
//! navigation, the same URLs return a whole document. htmx also requests the
//! whole document when it restores history. Thus each link is a real link that
//! the user can copy or open in a new tab. The forms need htmx, because HTML
//! alone has no `PUT` or `DELETE`.
//!
//! The URL spells a ledger location as `lotusctl` spells it on the command
//! line: `/ns/<namespace>/<path>`, with the path written `servers[0].host`.
//! Thus a path copied from one works in the other.
//!
//! `/chain` shows the chain that the values fold down from. It shows the
//! canonical chain as `lotusctl chain` prints it: one stanza per envelope,
//! newest first. The targets of each envelope link to their pages in the
//! browser. The query string (`?limit=`, `?since=`) limits the page as the
//! flags of that command do. `/peers` shows the state of the node in the
//! cluster, as `lotusctl status` prints it. It shows a dot per peer, green
//! when connected. The page polls itself, so the dots stay current. The links
//! to the two pages are at the bottom of the sidebar, separate from the
//! namespaces.
//!
//! Every read and write goes through [`lotus_sdk`]. [`router`] is the whole
//! server, an axum `Router` over a [`Client`](lotus_sdk::Client).

mod app;
pub use app::router;

mod chain;

mod error;
pub use error::Error;

mod form;
mod frame;
mod json;
mod known;

mod location;
pub use location::Location;

mod password;
mod peers;

mod view;
