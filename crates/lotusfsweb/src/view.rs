//! The pages, as HTML.
//!
//! There is one document: a sidebar of volumes next to the main pane. Each
//! link and form in it requests only the pane. (`hx-target` is inherited
//! from `body`, because htmx 4 does not inherit attributes by default.) The
//! response for the pane also contains the sidebar, out of band. Two things
//! do not use htmx:
//!  - The contents of a file, because they are not a page.
//!  - An upload, because it can take longer than the time that htmx gives
//!    a request.
//!
//! The editor is a page of its own, at `?edit`, so that the page of a file
//! does not change the file when a person only looks at it.

use axum::http::StatusCode;
use chrono::DateTime;
use filer_client::proto::{
    Mode, VolumeName,
    fs::{Attr, DirEntry, Kind, Time},
};
use maud::{DOCTYPE, Markup, html};

use crate::{
    Place,
    app::New,
    edit::{self, Draft},
    raw, upload,
};

/// The URL of the embedded htmx build.
pub const HTMX_URL: &str = "/static/htmx.min.js";
/// The URL of the stylesheet.
pub const STYLE_URL: &str = "/static/style.css";

/// The form field for the name of a new entry, or for a new name.
pub const NAME: &str = "name";
/// The form field for the kind of a new entry.
pub const KIND: &str = "kind";

/// One page: the contents of each part of the document.
#[derive(Debug)]
pub struct Page<'a> {
    /// All served volumes, in name order.
    pub volumes: Vec<&'a VolumeName>,
    /// The volume that the pane shows. The sidebar marks it.
    pub active: Option<&'a VolumeName>,
    pub title: String,
    pub pane: Markup,
}

/// The contents of a place on a volume.
#[derive(Debug)]
pub enum Held {
    Dir(Vec<DirEntry>),
    File {
        /// The contents, if they are short and are text.
        preview: Option<String>,
        /// Whether the editor can possibly open the file.
        editable: bool,
    },
    Symlink {
        target: String,
    },
}

/// The full document.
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
            // All links and forms inherit this, so all of them swap the pane.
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

/// Only the pane, for htmx to swap in. It also contains the title to use,
/// and the sidebar to replace out of band.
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

/// A link that goes to `to`. It works with and without script.
fn link(to: &Place, label: &str) -> Markup {
    let url = to.url();
    html! { a href=(url) hx-get=(url) hx-push-url="true" { (label) } }
}

/// The pane before the user selects a volume. `id` is the device id by
/// which the filers identify this server.
pub fn home(id: &str) -> Markup {
    html! {
        section.home {
            h1 { "iroh-lotus files" }
            p { "Pick a volume from the sidebar to browse what its filer serves." }
            p.note {
                "A filer admits this page by its device id, listed under the volume's "
                code { "allowed_clients" } " in the ledger:"
            }
            pre.value { (id) }
        }
    }
}

/// The path to `place`. Each step is a link, except the last step.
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

/// The contents of `place`. If the filer lets this client write, it also
/// shows the forms that change the place.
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
                    (new_entry(place, New::File))
                    (new_entry(place, New::Dir))
                }
            }
            Held::File { preview, editable } => {
                (facts(attr))
                p.fetch {
                    @if writable && *editable {
                        a href=(place.edit_url()) hx-get=(place.edit_url()) hx-push-url="true" { "Edit" }
                    }
                    // These do not use htmx, because the response is the file,
                    // not a pane.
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

/// The entries of a directory, one row for each, in name order.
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

/// The attributes of a file from the filer, other than its contents.
fn facts(attr: &Attr) -> Markup {
    html! {
        dl.status {
            dt { "Size" } dd { (attr.size) " bytes" }
            dt { "Modified" } dd { (when(attr.mtime)) }
            dt { "Mode" } dd { code { (permissions(attr)) } }
        }
    }
}

/// Sends files into a directory. This is a plain form that does not use
/// htmx. A large file can take longer than the time that htmx lets a request
/// run, and the browser shows the progress of a plain form.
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

/// Makes an empty file or a directory in the directory at `place`. The
/// browser goes to the editor of a new file.
fn new_entry(place: &Place, kind: New) -> Markup {
    let (summary, placeholder) = match kind {
        New::File => ("New text file", "notes.txt"),
        New::Dir => ("New directory", ""),
    };
    html! {
        details.mkdir {
            summary { (summary) }
            form hx-post=(place.url()) {
                input type="hidden" name=(KIND) value=(kind.as_str());
                label { "Name" input name=(NAME) placeholder=[(!placeholder.is_empty()).then_some(placeholder)] required; }
                button { "Create" }
            }
        }
    }
}

/// The text of the file at `place` in a form that saves it. If the filer
/// gives this client only `ro`, the text cannot be saved.
pub fn editor_pane(
    place: &Place,
    draft: &Draft,
    mode: Mode,
    notice: Option<&str>,
    error: Option<&str>,
) -> Markup {
    let writable = mode == Mode::ReadWrite;
    html! {
        (crumbs(place))
        header.pane-head {
            h1 { (place.name()) }
            span.badge { "editing · " (size(draft.contents.len() as u64)) }
            span.head { (mode) }
        }
        @if let Some(notice) = notice { p.notice { (notice) } }
        @if let Some(error) = error { p.error { (error) } }
        form.editor hx-put=(place.url()) {
            input type="hidden" name=(edit::WAS) value=(draft.was);
            input type="hidden" name=(edit::ENDINGS) value=(draft.endings.as_str());
            // The HTML parser drops one line end directly after the start
            // tag. This one goes, so that a first empty line of the text
            // stays.
            textarea name=(edit::CONTENTS) rows="24" spellcheck="false"
                aria-label=(format!("Text of {place}")) readonly[!writable] {
                "\n" (draft.contents)
            }
            div.editor-actions {
                @if writable { button { "Save" } }
                (link(place, "Close"))
            }
        }
        @if !writable {
            p.note { "This client may only read the volume." }
        }
    }
}

/// Gives the node at `place` a different name in the same directory.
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

/// A length in bytes, with three significant figures.
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    // Above 2^53 bytes, some precision is lost. The loss is much smaller
    // than three figures can show.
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

/// A point in time to the minute, in UTC. UTC is the one time zone that is
/// the same on the server and in all browsers.
fn when(time: Time) -> String {
    DateTime::from_timestamp(time.secs, time.nanos).map_or_else(
        || "—".to_owned(),
        |at| at.format("%Y-%m-%d %H:%M UTC").to_string(),
    )
}

/// The kind and permission bits, in the format of `lotusfs ls`.
fn permissions(attr: &Attr) -> String {
    let kind = match attr.kind {
        Kind::File => '-',
        Kind::Dir => 'd',
        Kind::Symlink => 'l',
    };
    format!("{kind}{:04o}", attr.mode)
}

/// A failure, in the pane, with a link back if there is one.
pub fn error_pane(place: Option<&Place>, status: StatusCode, message: &str) -> Markup {
    html! {
        @if let Some(place) = place { (crumbs(place)) }
        section.failure {
            h1 { (status.as_u16()) " " (status.canonical_reason().unwrap_or("Error")) }
            p.error { (message) }
        }
    }
}

/// A failure before the server could draw a page: the document with an
/// error pane, and no volumes in the sidebar.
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
