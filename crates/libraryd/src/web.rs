//! The reader's pages: shelves, search results and one page per edition.
//!
//! The pages only read. Writers use the versioned API through `lotuslib`.
//! The CSP refuses inline styles, so a cover gets its color from a class.

use std::{collections::BTreeSet, sync::Arc};

use axum::{
    Router,
    extract::{Path as RoutePath, Query, State as Extract, rejection::QueryRejection},
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use library_client::{Digest, Document, Format, Metadata, Record, Search};
use maud::{DOCTYPE, Markup, html};
use serde::{Deserialize, Serialize};

use crate::{
    State,
    catalog::{self, Reader, Sort},
    http::{Failure, failure, list_sources, record, resolve_library, show_record},
};

const PAGE_SIZE: u32 = 30;
const FETCH_PAGE: u32 = 100;
const SHELF_SIZE: u32 = 16;
const SHELVES: usize = 8;
const CLOTHS: u8 = 6;

type Result<T> = std::result::Result<T, PageError>;

/// PageError shows a failure as a page. The API shows the same failure as JSON.
struct PageError(Failure);

impl From<Failure> for PageError {
    fn from(error: Failure) -> Self {
        Self(error)
    }
}

impl From<catalog::Error> for PageError {
    fn from(error: catalog::Error) -> Self {
        Self(error.into())
    }
}

impl IntoResponse for PageError {
    fn into_response(self) -> Response {
        let Failure { status, message } = self.0;
        let heading = match status {
            StatusCode::NOT_FOUND => "Not in the catalog",
            _ if status.is_client_error() => "That request does not work",
            _ => "The library has a problem",
        };
        let body = html! {
            div class="notice" {
                h1 { (heading) }
                p { (message) }
                p { a href="/" { "Go to the shelves" } }
            }
        };
        (status, page(heading, "", body)).into_response()
    }
}

/// Browse is the query of the results page.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Browse {
    #[serde(skip_serializing_if = "Option::is_none")]
    q: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    library: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<Format>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sort: Option<Sort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<u32>,
}

impl Browse {
    fn text(text: &str) -> Self {
        Self {
            q: Some(text.to_owned()),
            ..Self::default()
        }
    }

    fn exact(text: &str) -> Self {
        Self::text(&format!("\"{}\"", text.replace('"', " ")))
    }

    fn kind(kind: &str) -> Self {
        Self {
            kind: Some(kind.to_owned()),
            ..Self::default()
        }
    }

    fn url(&self) -> String {
        let query = serde_urlencoded::to_string(self).expect("the query has scalar fields");
        format!("/browse?{query}")
    }

    /// With changes a filter and returns to the first page.
    fn with(&self, change: impl FnOnce(&mut Self)) -> Self {
        let mut next = Self {
            page: None,
            ..self.clone()
        };
        change(&mut next);
        next
    }

    fn number(&self) -> u32 {
        self.page.unwrap_or(1).max(1)
    }

    fn search(&self, state: &State) -> Search {
        resolve_library(
            state,
            Search {
                q: self.q.clone(),
                kind: self.kind.clone(),
                library: self.library.clone(),
                format: self.format,
                local: self.local,
                offset: (self.number() - 1).saturating_mul(PAGE_SIZE),
                limit: Some(PAGE_SIZE),
                ..Search::default()
            },
        )
    }
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/", get(shelves))
        .route("/browse", get(browse))
        .route("/record/{id}", get(edition))
        .route("/fetches", get(fetches))
        .route("/library.js", get(script))
        .route("/library.css", get(style))
        .fallback(missing)
}

async fn missing(uri: Uri) -> Response {
    if uri.path().starts_with("/v1/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    PageError(failure(StatusCode::NOT_FOUND, "There is no such page.")).into_response()
}

async fn shelves(Extract(state): Extract<Arc<State>>) -> Result<Markup> {
    let active = state.active();
    let all = Search::default();
    let total = state.catalog.total(&all, &active)?;
    let libraries = state.catalog.origins(&all, &active)?.len();
    let kinds = state.catalog.kinds(&all, &active)?;
    let recent = shelf(&state, &all, Sort::Added)?;
    let by_kind = kinds
        .iter()
        .take(SHELVES)
        .map(|(kind, count)| {
            let query = Search {
                kind: Some(kind.clone()),
                ..Search::default()
            };
            Ok((kind, *count, shelf(&state, &query, Sort::Title)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let newest = Browse {
        sort: Some(Sort::Added),
        ..Browse::default()
    };
    Ok(page(
        "Shelves",
        "",
        html! {
            @if total == 0 {
                div class="notice" {
                    h1 { "The shelves are empty" }
                    p { "Add a PDF or EPUB with " code { "lotuslib deposit" } ". Titles from other libraries appear when they sync." }
                }
            } @else {
                p class="holdings" {
                    (counted(total, "title")) " from " (counted(libraries, "library"))
                    " · " a href=(Browse::default().url()) { "Browse the full catalog" }
                }
                (shelf_section("Recently added", &newest.url(), None, &recent))
                @for (kind, count, books) in &by_kind {
                    (shelf_section(&plural(&kind_name(kind)), &Browse::kind(kind).url(), Some(*count), books))
                }
            }
        },
    ))
}

fn shelf(state: &State, query: &Search, sort: Sort) -> Result<Vec<Record>> {
    let query = Search {
        limit: Some(SHELF_SIZE),
        ..query.clone()
    };
    Ok(state
        .catalog
        .search(&query, &state.active(), sort)?
        .into_iter()
        .take(SHELF_SIZE as usize)
        .map(|(origin, publication)| record(state, &origin, publication))
        .collect())
}

fn shelf_section(title: &str, url: &str, count: Option<u32>, books: &[Record]) -> Markup {
    html! {
        section class="shelf" {
            div class="shelf-head" {
                h2 { a href=(url) { (title) } }
                @if let Some(count) = count { span class="count" { (count) } }
            }
            ul class="books" tabindex="0" aria-label=(title) {
                @for book in books {
                    @let meta = &book.publication.metadata;
                    li {
                        a class="book" href=(record_link(&book.qualified_id)) {
                            div class="stand" { (cover(book)) }
                            span class="book-title" { (&meta.title) }
                            span class="book-by" { (byline(meta)) }
                        }
                    }
                }
            }
        }
    }
}

async fn browse(
    Extract(state): Extract<Arc<State>>,
    query: std::result::Result<Query<Browse>, QueryRejection>,
) -> Result<Markup> {
    let Query(query) =
        query.map_err(|error| failure(StatusCode::BAD_REQUEST, error.body_text()))?;
    let active = state.active();
    let search = query.search(&state);
    let text = query.q.as_deref().unwrap_or_default().trim();
    let sort = query.sort.unwrap_or_default();
    let total = state.catalog.total(&search, &active)?;
    let records: Vec<_> = state
        .catalog
        .search(&search, &active, sort)?
        .into_iter()
        .take(PAGE_SIZE as usize)
        .map(|(origin, publication)| record(&state, &origin, publication))
        .collect();
    let rows = records
        .iter()
        .map(|record| Ok((record, availability(&state, record)?)))
        .collect::<Result<Vec<_>>>()?;
    let heading = match (text, &query.kind) {
        ("", Some(kind)) => plural(&kind_name(kind)),
        ("", None) => "All titles".to_owned(),
        _ => format!("Results for “{text}”"),
    };
    let sorts = [
        (Sort::Relevance, "Best match"),
        (Sort::Title, "Title"),
        (Sort::Newest, "Newest"),
        (Sort::Added, "Recently added"),
    ];
    let shown = match (text, sort) {
        ("", Sort::Relevance) => Sort::Title,
        _ => sort,
    };
    let pages = total.div_ceil(PAGE_SIZE);
    let number = query.number();
    let turn = |to: u32| Browse {
        page: Some(to),
        ..query.clone()
    };
    Ok(page(
        &heading,
        text,
        html! {
            div class="catalog" {
                (filters(&state, &query, &search)?)
                section class="results" {
                    div class="results-head" {
                        h1 { (heading) }
                        span class="count" { (counted(total, "title")) }
                    }
                    @if total > 1 {
                        nav class="sorts" aria-label="Sort" {
                            span { "Sort by" }
                            @for (option, label) in sorts {
                                @if option != Sort::Relevance || !text.is_empty() {
                                    a href=(query.with(|next| next.sort = Some(option)).url())
                                        aria-current=[(option == shown).then_some("true")] { (label) }
                                }
                            }
                            a class="to-filters" href="#filters" { "Filters" }
                        }
                    }
                    @if rows.is_empty() {
                        div class="notice" {
                            p { "No titles match. Search covers titles, authors, identifiers, tags and descriptions, not the text inside documents." }
                            p { a href=(Browse::default().url()) { "Browse the full catalog" } }
                        }
                    }
                    ol class="rows" {
                        @for (record, availability) in &rows { (row(record, availability)) }
                    }
                    @if pages > 1 {
                        nav class="pages" aria-label="Pages" {
                            @if number > 1 { a rel="prev" href=(turn(number - 1).url()) { "Previous" } }
                            span { "Page " (number) " of " (pages) }
                            @if number < pages { a rel="next" href=(turn(number + 1).url()) { "Next" } }
                        }
                    }
                }
            }
        },
    ))
}

fn row(record: &Record, availability: &Availability) -> Markup {
    let meta = &record.publication.metadata;
    html! {
        li {
            a class="row-cover" href=(record_link(&record.qualified_id)) tabindex="-1" aria-hidden="true" { (cover(record)) }
            div {
                h2 { a href=(record_link(&record.qualified_id)) { (&meta.title) } }
                p class="by" { (byline(meta)) }
                p class="facts" {
                    span { (kind_name(&meta.kind)) }
                    @if let Some(id) = meta.identifiers.first() { span { (&id.scheme) " " (&id.value) } }
                    @for doc in &record.publication.documents {
                        span { (format_name(doc.media_type)) " " (size(doc.size)) }
                    }
                }
                @if !meta.description.is_empty() { p class="blurb" { (&meta.description) } }
            }
            (availability.badge())
        }
    }
}

fn filters(state: &State, query: &Browse, search: &Search) -> Result<Markup> {
    let active = state.active();
    let count = |change: &dyn Fn(&mut Search)| -> Result<u32> {
        let mut search = search.clone();
        change(&mut search);
        Ok(state.catalog.total(&search, &active)?)
    };
    let kinds = state
        .catalog
        .kinds(search, &active)?
        .into_iter()
        .map(|(kind, count)| {
            let on = query
                .kind
                .as_ref()
                .is_some_and(|other| other.eq_ignore_ascii_case(&kind));
            let label = kind_name(&kind);
            let url = query.with(|next| next.kind = (!on).then_some(kind)).url();
            Choice {
                label,
                count,
                on,
                url,
            }
        })
        .collect();
    let libraries = state
        .catalog
        .origins(search, &active)?
        .into_iter()
        .map(|(origin, count)| {
            let on = search.library.as_ref() == Some(&origin);
            let label = library_name(state, &origin);
            let url = query
                .with(|next| next.library = (!on).then(|| label.clone()))
                .url();
            Choice {
                label,
                count,
                on,
                url,
            }
        })
        .collect();
    let formats = [Format::Pdf, Format::Epub]
        .into_iter()
        .map(|format| {
            let on = query.format == Some(format);
            Ok(Choice {
                label: format_name(format).to_owned(),
                count: count(&|search| search.format = Some(format))?,
                on,
                url: query
                    .with(|next| next.format = (!on).then_some(format))
                    .url(),
            })
        })
        .collect::<Result<_>>()?;
    let on = query.local == Some(true);
    let here = vec![Choice {
        label: "In this library".to_owned(),
        count: count(&|search| search.local = Some(true))?,
        on,
        url: query.with(|next| next.local = (!on).then_some(true)).url(),
    }];
    let groups: [(&str, Vec<Choice>); 4] = [
        ("Kind", kinds),
        ("Library", libraries),
        ("Format", formats),
        ("Availability", here),
    ];
    Ok(html! {
        aside id="filters" class="filters" aria-label="Filters" {
            @for (title, choices) in &groups {
                @if choices.iter().any(|choice| choice.on || choice.count > 0) {
                    h2 { (title) }
                    ul {
                        @for choice in choices {
                            @if choice.on || choice.count > 0 {
                                li {
                                    a href=(&choice.url) aria-current=[choice.on.then_some("true")] {
                                        span { (&choice.label) }
                                        span class="count" { (choice.count) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

struct Choice {
    label: String,
    count: u32,
    on: bool,
    url: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Turn {
    page: Option<u32>,
}

/// Fetches shows who received which file from this library.
async fn fetches(
    Extract(state): Extract<Arc<State>>,
    turn: std::result::Result<Query<Turn>, QueryRejection>,
) -> Result<Markup> {
    let Query(turn) = turn.map_err(|error| failure(StatusCode::BAD_REQUEST, error.body_text()))?;
    let total = state.catalog.fetch_count()?;
    let pages = total.div_ceil(FETCH_PAGE).max(1);
    let number = turn.page.unwrap_or(1).clamp(1, pages);
    let rows = state
        .catalog
        .fetches(FETCH_PAGE, (number - 1) * FETCH_PAGE)?;
    Ok(page(
        "Fetches",
        "",
        html! {
            div class="results-head" {
                h1 { "Fetches" }
                span class="count" { (total) " in total" }
            }
            p class="by" { "Files that this library sent, latest first. Times are UTC." }
            @if rows.is_empty() {
                div class="notice" { p { "Nobody has fetched a file yet." } }
            } @else {
                div class="fetches" {
                    table {
                        thead { tr { th { "When" } th { "Who" } th { "Title" } th class="sent" { "Sent" } } }
                        tbody {
                            @for fetch in &rows {
                                tr {
                                    td { time datetime=(fetch.at) { (fetch.at.replace('T', " ").trim_end_matches('Z')) } }
                                    @match &fetch.reader {
                                        Reader::Library { id, name } => td title=(id) { (name) },
                                        Reader::Http => td class="by" { "Web or CLI" },
                                    }
                                    td {
                                        @match &fetch.record {
                                            Some(id) => a href=(record_link(id)) { (fetch.title) },
                                            None => (fetch.title),
                                        }
                                    }
                                    td class="sent" { (sent(fetch.sent, fetch.size)) }
                                }
                            }
                        }
                    }
                }
            }
            @if pages > 1 {
                nav class="pages" aria-label="Pages" {
                    @if number > 1 { a rel="prev" href={ "/fetches?page=" (number - 1) } { "Previous" } }
                    span { "Page " (number) " of " (pages) }
                    @if number < pages { a rel="next" href={ "/fetches?page=" (number + 1) } { "Next" } }
                }
            }
        },
    ))
}

fn sent(sent: u64, total: u64) -> String {
    if sent >= total {
        size(total)
    } else {
        format!("{} of {}", size(sent), size(total))
    }
}

async fn edition(
    Extract(state): Extract<Arc<State>>,
    RoutePath(id): RoutePath<String>,
) -> Result<Markup> {
    let record = show_record(&state, &id)?;
    let meta = &record.publication.metadata;
    // A link can name a record that no active library lists.
    let find = |id: &String| show_record(&state, id).ok();
    let variants: Vec<_> = state
        .catalog
        .linked(&id, &state.active())?
        .iter()
        .filter_map(find)
        .collect();
    let related: Vec<_> = [
        ("Edition of", &meta.edition_of),
        ("Supersedes", &meta.supersedes),
        ("Amends", &meta.amends),
        ("Corrects", &meta.corrects),
    ]
    .into_iter()
    .flat_map(|(label, ids)| ids.iter().map(move |id| (label, id)))
    .map(|(label, id)| (label, find(id)))
    .collect();
    let facts = [
        ("Edition", &meta.edition),
        ("Publisher", &meta.publisher),
        ("Published", &meta.published),
        ("Language", &meta.language),
    ];
    let copies = record
        .publication
        .documents
        .iter()
        .map(|doc| Ok((doc, holding(&state, doc.hash)?)))
        .collect::<Result<Vec<_>>>()?;
    let holders = holders(&state, &record)?;
    Ok(page(
        &meta.title,
        "",
        html! {
            article class="edition" {
                div class="edition-cover" { (cover(&record)) }
                div class="edition-body" {
                    p class="eyebrow" { a href=(Browse::kind(&meta.kind).url()) { (kind_name(&meta.kind)) } }
                    h1 { (&meta.title) }
                    @if !meta.authors.is_empty() {
                        p class="authors" {
                            @for (index, author) in meta.authors.iter().enumerate() {
                                @if index > 0 { ", " }
                                a href=(Browse::exact(author).url()) { (author) }
                            }
                        }
                    }
                    ul class="copies" {
                        @for (doc, holding) in &copies { li { (copy(doc, holding, copies.len() > 1)) } }
                        @if copies.is_empty() { li { p { "This record has no document." } } }
                    }
                    @if !meta.description.is_empty() { p class="description" { (&meta.description) } }
                    @if !meta.tags.is_empty() {
                        ul class="tags" {
                            @for tag in &meta.tags { li { a href=(Browse::exact(tag).url()) { (tag) } } }
                        }
                    }
                    dl {
                        @for (label, value) in facts {
                            @if !value.is_empty() { dt { (label) } dd { (value) } }
                        }
                        @for id in &meta.identifiers { dt { (&id.scheme) } dd { (&id.value) } }
                        @if !meta.notes.is_empty() { dt { "Notes" } dd { (&meta.notes) } }
                        @for (label, other) in &related {
                            dt { (label) }
                            dd {
                                @if let Some(other) = other {
                                    a href=(record_link(&other.qualified_id)) { (&other.publication.metadata.title) }
                                } @else { "A record that is not in this catalog" }
                            }
                        }
                        @if !holders.is_empty() { dt { "Copies at" } dd { (holders) } }
                        dt { "Cataloged by" }
                        dd { (&record.library) @if record.stale { " (this entry may be out of date)" } }
                    }
                }
            }
            @if !variants.is_empty() {
                (shelf_section("Same edition, other records", "#", None, &variants))
            }
        },
    ))
}

fn copy(doc: &Document, holding: &Availability, name_file: bool) -> Markup {
    let verb = match doc.media_type {
        Format::Pdf => "Read PDF",
        Format::Epub => "Download EPUB",
    };
    let reachable = matches!(holding, Availability::Here | Availability::Fetch(_));
    html! {
        a class=(if reachable { "read" } else { "read unreachable" })
            href=(format!("/v1/documents/{}", doc.hash))
            data-remote=[(!matches!(holding, Availability::Here)).then_some("true")] { (verb) }
        span class="file" {
            @if name_file { (&doc.filename) " · " }
            (size(doc.size))
        }
        @if !reachable { (holding.badge()) }
        span class="progress" role="status" {}
    }
}

/// Holders names the libraries with a copy of any document of a record.
fn holders(state: &State, record: &Record) -> Result<String> {
    let mut known = BTreeSet::new();
    let mut online = BTreeSet::new();
    for doc in &record.publication.documents {
        let sources = list_sources(state, doc.hash)?;
        known.extend(sources.known);
        online.extend(sources.online);
    }
    let mut names: Vec<_> = known
        .iter()
        .map(|id| {
            let offline = if online.contains(id) {
                ""
            } else {
                " (offline)"
            };
            format!("{}{offline}", library_name(state, id))
        })
        .collect();
    names.sort();
    Ok(names.join(", "))
}

/// Availability says what must happen before a reader gets a document.
enum Availability {
    Here,
    Fetch(Vec<String>),
    Offline,
    Nowhere,
}

impl Availability {
    fn badge(&self) -> Markup {
        let (class, text) = match self {
            Self::Here => ("here", "In this library".to_owned()),
            Self::Fetch(names) => ("fetch", format!("At {}", names.join(", "))),
            Self::Offline => ("offline", "Offline".to_owned()),
            Self::Nowhere => ("offline", "No copy reported".to_owned()),
        };
        html! { span class=(format!("badge {class}")) { (text) } }
    }

    /// Rank puts the easiest copy first.
    fn rank(&self) -> u8 {
        match self {
            Self::Here => 0,
            Self::Fetch(_) => 1,
            Self::Offline => 2,
            Self::Nowhere => 3,
        }
    }
}

fn holding(state: &State, digest: Digest) -> Result<Availability> {
    let sources = list_sources(state, digest)?;
    Ok(if sources.available_locally {
        Availability::Here
    } else if !sources.online.is_empty() {
        Availability::Fetch(
            sources
                .online
                .iter()
                .map(|id| library_name(state, id))
                .collect(),
        )
    } else if !sources.known.is_empty() {
        Availability::Offline
    } else {
        Availability::Nowhere
    })
}

fn availability(state: &State, record: &Record) -> Result<Availability> {
    let copies = record
        .publication
        .documents
        .iter()
        .map(|doc| holding(state, doc.hash))
        .collect::<Result<Vec<_>>>()?;
    Ok(copies
        .into_iter()
        .min_by_key(Availability::rank)
        .unwrap_or(Availability::Nowhere))
}

/// Cover draws a jacket from the metadata: cloth for a book, a title page for
/// a paper, and a designation for a standard.
fn cover(record: &Record) -> Markup {
    let meta = &record.publication.metadata;
    let kind = meta.kind.to_lowercase();
    let binding = if kind.contains("book") || kind == "novel" {
        "cloth"
    } else if ["standard", "spec"].iter().any(|name| kind.contains(name)) {
        "standard"
    } else {
        "paper"
    };
    let cloth = blake3::hash(record.qualified_id.as_bytes()).as_bytes()[0] % CLOTHS;
    let word = meta
        .title
        .split([' ', '-'])
        .map(|word| word.chars().count());
    let length = match (meta.title.chars().count(), word.max().unwrap_or_default()) {
        (0..=28, 0..=10) => "short",
        (0..=60, 0..=12) => "medium",
        _ => "long",
    };
    let mark = match meta.identifiers.first() {
        Some(id) if binding == "standard" => format!("{} {}", id.scheme, id.value),
        _ if binding == "cloth" => String::new(),
        _ => kind_name(&meta.kind),
    };
    html! {
        div class=(format!("cover {binding} c{cloth} {length}")) aria-hidden="true" {
            div class="face" {
                @if !mark.is_empty() { span class="mark" { (mark) } }
                span class="cover-title" { (&meta.title) }
                span class="cover-by" { (meta.authors.join(", ")) }
            }
        }
    }
}

fn page(title: &str, search: &str, contents: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · Lotus Library" }
                link rel="stylesheet" href="/library.css";
                script src="/library.js" defer {}
            }
            body {
                header class="top" {
                    a class="wordmark" href="/" { "Lotus Library" }
                    form action="/browse" role="search" {
                        input type="search" name="q" value=(search) aria-label="Search the catalog"
                            placeholder="Title, author, ISBN, DOI…";
                        button { "Search" }
                    }
                    a class="log" href="/fetches" { "Fetches" }
                }
                main { (contents) }
            }
        }
    }
}

fn record_link(id: &str) -> String {
    format!("/record/{}", id.replace('/', "%2F"))
}

fn library_name(state: &State, origin: &str) -> String {
    iroh::EndpointId::from_z32(origin)
        .ok()
        .and_then(|id| state.peers().remove(&id))
        .map_or_else(|| origin.to_owned(), |peer| peer.label)
}

fn byline(meta: &Metadata) -> String {
    let authors = match meta.authors.as_slice() {
        [] => meta.publisher.clone(),
        [one] => one.clone(),
        [one, two] => format!("{one} and {two}"),
        [first, ..] => format!("{first} and others"),
    };
    [authors, meta.published.clone()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Kind name shows a free-text kind with an initial capital.
fn kind_name(kind: &str) -> String {
    let mut chars = kind.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

fn plural(name: &str) -> String {
    match name.strip_suffix('y') {
        _ if name.ends_with('s') => name.to_owned(),
        Some(stem) if !stem.ends_with(['a', 'e', 'o', 'u']) => format!("{stem}ies"),
        _ => format!("{name}s"),
    }
}

fn counted<N: std::fmt::Display + PartialEq + From<u8>>(count: N, name: &str) -> String {
    if count == N::from(1) {
        format!("{count} {name}")
    } else {
        format!("{count} {}", plural(name))
    }
}

fn format_name(format: Format) -> &'static str {
    match format {
        Format::Pdf => "PDF",
        Format::Epub => "EPUB",
    }
}

fn size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => format!("{} KB", bytes / 1_000),
        _ => format!("{}.{} MB", bytes / 1_000_000, bytes % 1_000_000 / 100_000),
    }
}

async fn script() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("library.js"),
    )
}

async fn style() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("library.css"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_read_as_words() {
        assert_eq!(plural(&kind_name("book")), "Books");
        assert_eq!(counted(2_u32, "library"), "2 libraries");
        assert_eq!(counted(1_u32, "title"), "1 title");
    }

    #[test]
    fn a_filter_change_returns_to_the_first_page() {
        let query = Browse {
            page: Some(4),
            ..Browse::text("raft")
        };
        let next = query.with(|next| next.local = Some(true));
        assert_eq!(next.url(), "/browse?q=raft&local=true");
    }
}
