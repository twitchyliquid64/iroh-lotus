//! The pages, as HTML.
//!
//! One document: a sidebar of volumes beside the main pane. Every link
//! and form in it asks for the pane alone (`hx-target` is inherited from
//! `body`, htmx 4 inheriting nothing on its own) and the pane's answer
//! carries the sidebar out of band. Two things go around htmx: a file's
//! contents, which are no page, and an upload, which outlasts the time
//! htmx gives a request.

use axum::http::StatusCode;
use chrono::DateTime;
use filer_client::proto::{
    Mode, VolumeName,
    fs::{Attr, DirEntry, Kind, Time},
};
use maud::{DOCTYPE, Markup, html};

use crate::{Place, raw, upload};

/// Where the embedded htmx build is served.
pub const HTMX_URL: &str = "/static/htmx.min.js";
/// Where the stylesheet is served.
pub const STYLE_URL: &str = "/static/style.css";

/// The form field a new directory, or a new name, is typed in.
pub const NAME: &str = "name";

/// One page: what fills each part of the document.
#[derive(Debug)]
pub struct Page<'a> {
    /// Every volume served, in name order.
    pub volumes: Vec<&'a VolumeName>,
    /// The volume the pane is about, marked in the sidebar.
    pub active: Option<&'a VolumeName>,
    pub title: String,
    pub pane: Markup,
}

/// What a place on a volume turned out to hold.
#[derive(Debug)]
pub enum Held {
    Dir(Vec<DirEntry>),
    File {
        /// The contents, where they are short and text.
        preview: Option<String>,
    },
    Symlink {
        target: String,
    },
}

/// The whole document.
pub fn document(page: Page<'_>) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (page.title) }
                link rel="stylesheet" href=(STYLE_URL);
                script src=(HTMX_URL) {}
            }
            // Inherited by every link and form: all of them swap the pane.
            body hx-target:inherited="#main" {
                div.shell {
                    aside.side {
                        a.brand href="/" hx-get="/" hx-push-url="true" { "lotus files" }
                        (sidebar(&page.volumes, page.active, None))
                    }
                    main #main { (page.pane) }
                }
            }
        }
    }
}

/// The pane alone, for htmx to swap in — the title to take, and the
/// sidebar to put in place out of band.
pub fn fragment(page: Page<'_>) -> Markup {
    html! {
        title { (page.title) }
        (page.pane)
        (sidebar(&page.volumes, page.active, Some("outerHTML")))
    }
}

fn sidebar(volumes: &[&VolumeName], active: Option<&VolumeName>, swap_oob: Option<&str>) -> Markup {
    html! {
        nav #sidebar hx-swap-oob=[swap_oob] aria-label="Volumes" {
            ul.volumes {
                @for volume in volumes {
                    li.active[active == Some(*volume)] {
                        (link(&Place::root((*volume).clone()), volume.as_str()))
                    }
                }
            }
            footer { "lotusfsweb " (version::VERSION) }
        }
    }
}

/// A link that browses to `to`, whether or not script is on.
fn link(to: &Place, label: &str) -> Markup {
    let url = to.url();
    html! { a href=(url) hx-get=(url) hx-push-url="true" { (label) } }
}

/// The pane before any volume is picked. `id` is the endpoint id the
/// filers know this server by.
pub fn home(id: &str) -> Markup {
    html! {
        section.home {
            h1 { "iroh-lotus files" }
            p { "Pick a volume from the sidebar to browse what its filer serves." }
            p.note {
                "A filer admits this page by its endpoint id, listed under the volume's "
                code { "allowed_clients" } " in the ledger:"
            }
            pre.value { (id) }
        }
    }
}

/// The way to `place`, each step a link but the last.
fn crumbs(place: &Place) -> Markup {
    let crumbs: Vec<_> = place.crumbs().collect();
    let (here, before) = crumbs.split_last().expect("a place's crumbs end on itself");
    html! {
        nav.crumbs aria-label="Breadcrumb" {
            a href="/" hx-get="/" hx-push-url="true" { "Home" }
            @for crumb in before {
                span.sep { "›" }
                (link(crumb, crumb.name()))
            }
            span.sep { "›" }
            span.current { (here.name()) }
        }
    }
}

/// What `place` holds, and — where the filer lets this client write — the
/// forms that change it.
pub fn place_pane(
    place: &Place,
    attr: &Attr,
    held: &Held,
    mode: Mode,
    notice: Option<&str>,
) -> Markup {
    let writable = mode == Mode::ReadWrite;
    html! {
        (crumbs(place))
        header.pane-head {
            h1 { (place.name()) }
            span.badge {
                @match held {
                    Held::Dir(entries) => { "directory · " (entries.len()) }
                    Held::File { .. } => { "file · " (size(attr.size)) }
                    Held::Symlink { .. } => { "symlink" }
                }
            }
            span.head { (mode) }
        }
        @if let Some(notice) = notice { p.notice { (notice) } }
        @match held {
            Held::Dir(entries) => {
                (listing(place, entries, writable))
                @if writable {
                    (upload_form(place))
                    (new_directory(place))
                }
            }
            Held::File { preview } => {
                (facts(attr))
                p.fetch {
                    // No htmx on these: the answer is the file, not a pane.
                    a href=(place.raw_url()) download=(place.name()) { "Download" }
                    @if raw::shown_as(place.name()).is_some() {
                        a href=(place.raw_url()) target="_blank" rel="noopener" { "Open" }
                    }
                }
                @if raw::is_image(place.name()) {
                    img.preview src=(place.raw_url()) alt=(place.name());
                }
                @if let Some(text) = preview { pre.value { (text) } }
            }
            Held::Symlink { target } => {
                (facts(attr))
                p { "Points at " code { (target) } ". The filer stores a link and never follows one." }
            }
        }
        @if !writable {
            p.note { "This client may only read the volume." }
        } @else if !place.is_root() {
            (rename(place))
            (delete(place, matches!(held, Held::Dir(_))))
        }
    }
}

/// A directory's entries, one row each, in name order.
fn listing(place: &Place, entries: &[DirEntry], writable: bool) -> Markup {
    html! {
        @if entries.is_empty() {
            p.empty { "Empty." }
        } @else {
            table.entries {
                thead { tr {
                    th { "Name" } th.size { "Size" } th { "Modified" } th { "Mode" } th {}
                } }
                tbody {
                    @for entry in entries {
                        @let child = place.child(entry.name.clone());
                        @let name = entry.name.as_str();
                        tr {
                            td.name {
                                @match entry.attr.kind {
                                    Kind::Dir => (link(&child, &format!("{name}/"))),
                                    Kind::File => (link(&child, name)),
                                    Kind::Symlink => (link(&child, &format!("{name}@"))),
                                }
                            }
                            td.size {
                                @if entry.attr.kind == Kind::File { (size(entry.attr.size)) }
                            }
                            td.when { (when(entry.attr.mtime)) }
                            td.mode { (permissions(&entry.attr)) }
                            td.actions {
                                @if writable {
                                    button.danger.small hx-delete=(child.url())
                                        hx-confirm=(format!("Delete {child}?")) { "Delete" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// What the filer says of a file, beyond its contents.
fn facts(attr: &Attr) -> Markup {
    html! {
        dl.status {
            dt { "Size" } dd { (attr.size) " bytes" }
            dt { "Modified" } dd { (when(attr.mtime)) }
            dt { "Mode" } dd { code { (permissions(attr)) } }
        }
    }
}

/// Sends files into a directory. A plain form, outside htmx: a large
/// file takes longer than htmx lets a request run, and the browser shows
/// how far a plain one has got.
fn upload_form(place: &Place) -> Markup {
    html! {
        details.add open {
            summary { "Upload files" }
            form action=(place.url()) method="post" enctype="multipart/form-data" {
                label {
                    "Files"
                    input type="file" name=(upload::FIELD) multiple required;
                }
                p.note { "A file already here under the same name is replaced." }
                button { "Upload" }
            }
        }
    }
}

fn new_directory(place: &Place) -> Markup {
    html! {
        details.mkdir {
            summary { "New directory" }
            form hx-post=(place.url()) {
                label { "Name" input name=(NAME) required; }
                button { "Create" }
            }
        }
    }
}

/// Gives what is at `place` another name in the directory it is in.
fn rename(place: &Place) -> Markup {
    html! {
        details.rename {
            summary { "Rename" }
            form hx-patch=(place.url()) {
                label { "New name" input name=(NAME) value=(place.name()) required; }
                button { "Rename" }
            }
        }
    }
}

fn delete(place: &Place, is_dir: bool) -> Markup {
    html! {
        div.danger-zone {
            button.danger hx-delete=(place.url()) hx-confirm=(format!("Delete {place}?")) {
                @if is_dir { "Delete directory" } @else { "Delete" }
            }
            @if is_dir { p.note { "Only an empty directory can be deleted." } }
        }
    }
}

/// A length in bytes, to three figures.
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    // Precision lost past 2^53 bytes is far below what three figures show.
    let (scaled, unit) = UNITS
        .iter()
        .fold((bytes as f64, "B"), |(scaled, unit), next| {
            if scaled >= 1024.0 {
                (scaled / 1024.0, *next)
            } else {
                (scaled, unit)
            }
        });
    match scaled {
        s if s < 10.0 => format!("{s:.2} {unit}"),
        s if s < 100.0 => format!("{s:.1} {unit}"),
        s => format!("{s:.0} {unit}"),
    }
}

/// A point in time to the minute, in UTC — the one zone the server and
/// every browser agree on.
fn when(time: Time) -> String {
    DateTime::from_timestamp(time.secs, time.nanos).map_or_else(
        || "—".to_owned(),
        |at| at.format("%Y-%m-%d %H:%M UTC").to_string(),
    )
}

/// Kind and permission bits, as `lotusfs ls` writes them.
fn permissions(attr: &Attr) -> String {
    let kind = match attr.kind {
        Kind::File => '-',
        Kind::Dir => 'd',
        Kind::Symlink => 'l',
    };
    format!("{kind}{:04o}", attr.mode)
}

/// A failure, in the pane, with the way back where there is one.
pub fn error_pane(place: Option<&Place>, status: StatusCode, message: &str) -> Markup {
    html! {
        @if let Some(place) = place { (crumbs(place)) }
        section.failure {
            h1 { (status.as_u16()) " " (status.canonical_reason().unwrap_or("Error")) }
            p.error { (message) }
        }
    }
}

/// A failure before any page could be drawn: the document around an
/// error pane, with no volumes listed beside it.
pub fn bare(status: StatusCode, message: &str) -> Markup {
    document(Page {
        volumes: Vec::new(),
        active: None,
        title: format!("{} · lotusfsweb", status.as_u16()),
        pane: error_pane(None, status, message),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_reads_to_three_figures() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1024), "1.00 KiB");
        assert_eq!(size(1536), "1.50 KiB");
        assert_eq!(size(20 * 1024 * 1024), "20.0 MiB");
        assert_eq!(size(300 * 1024 * 1024 * 1024), "300 GiB");
    }
}
