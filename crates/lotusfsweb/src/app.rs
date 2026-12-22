//! The server: its routes, and the action of each route on a volume.
//!
//! Each place on a volume has one URL, `/v/<volume>[/<path>]`. The HTTP
//! method sets the action at that place:
//!  - `GET` shows the place: the listing of a directory, the attributes of a
//!    file with a preview if the file is text of at most 64 KiB, or the
//!    target of a symlink. `GET` with the query `?edit` shows the text of a
//!    file in the editor (see `edit`).
//!  - `POST` adds an entry to the directory at the place: the files of a
//!    multipart form, or the directory or empty file that an ordinary form
//!    names. After a new file, the browser goes to its editor.
//!  - `PUT` replaces the contents of a file with the text of the editor.
//!  - `PATCH` gives the place a different name in the same directory. It
//!    refuses a name that is in use, although the rename of the protocol
//!    replaces the target. From a page, a typing error could thus delete a
//!    file.
//!  - `DELETE` unlinks a file or a symlink, or removes an empty directory.
//!
//! `/raw/<volume>/<path>` gives the contents of a file.
//!
//! The routes of a place have no body limit, because an upload has the size
//! of its file. The handlers read the small forms on the same routes
//! themselves, up to 16 KiB, or up to about four times [`EDIT_MAX`] for the
//! editor.
//!
//! The server refuses a write whose `Sec-Fetch-Site` header shows that it
//! came from another origin (`same_site`). A multipart post needs no
//! preflight. Thus, without this check, any page in the browser can write to
//! a volume as this client.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, Form, FromRequest, FromRequestParts, Multipart, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use filer_client::{
    Session,
    proto::{
        Mode, VolumeName,
        fs::{
            Attr, Create, Errno, GetAttr, Kind, Mkdir, Name, NodeId, Read, ReadLink, Rename,
            Request as Op, Rmdir, Unlink,
        },
    },
};
use lotus_auth::DeviceId;
use serde::{Deserialize, de::DeserializeOwned};

use crate::{
    Error, Place,
    edit::{self, Draft, EDIT_MAX},
    frame::Frame,
    raw, upload,
    view::{self, Held, Page},
};

const HTMX: &str = include_str!("../static/htmx.min.js");
const STYLE: &str = include_str!("../static/style.css");

/// The response header that changes the URL of the browser after a write.
const HX_PUSH_URL: HeaderName = HeaderName::from_static("hx-push-url");

/// The request header in which a browser tells the relation between this
/// server and the page that sent the request.
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// The URL from which all volumes are reached.
const HOME_URL: &str = "/";

/// The maximum size of a form that is not an upload. A name is at most 255
/// bytes.
const FORM_MAX: usize = 16 * 1024;

/// The maximum size of a save from the editor. Percent-encoding makes a
/// byte at most three bytes, and a line end in a form is two bytes.
const EDIT_FORM_MAX: usize = 4 * EDIT_MAX as usize + FORM_MAX;

/// The maximum size of a file for which a page shows the contents.
const PREVIEW_MAX: u64 = 64 * 1024;

/// The permissions of a new directory. These are the permissions that
/// `mkdir` gives with the usual umask.
const DIR_MODE: u32 = 0o755;

/// Two sessions given to one server are for the same volume.
#[derive(Debug, thiserror::Error)]
#[error("the volume `{0}` is given twice; a volume is served from one filer")]
pub struct DuplicateVolume(VolumeName);

#[derive(Debug, Clone)]
struct App {
    /// The device id by which the filers identify this server.
    id: Arc<str>,
    volumes: Arc<BTreeMap<VolumeName, Arc<Session>>>,
}

/// The full server: one volume for each session, all speaking for the
/// device `id`. The sessions are keyed by the name of their volume. Two
/// sessions for the same volume are an error. The server dials a volume only
/// when a user first browses it.
pub fn router(
    id: DeviceId,
    sessions: impl IntoIterator<Item = Session>,
) -> Result<Router, DuplicateVolume> {
    let id: Arc<str> = id.to_z32().into();
    let volumes = sessions
        .into_iter()
        .try_fold(BTreeMap::new(), |mut volumes, session| {
            let volume = session.volume().clone();
            match volumes.insert(volume.clone(), Arc::new(session)) {
                None => Ok(volumes),
                Some(_) => Err(DuplicateVolume(volume)),
            }
        })?;

    // An upload has the size of the file. The volume sets the limit.
    let place = get(browse)
        .post(add)
        .put(save)
        .patch(rename)
        .delete(remove)
        .layer(DefaultBodyLimit::disable());
    Ok(Router::new()
        .route(HOME_URL, get(home))
        .route("/v/{volume}", place.clone())
        .route("/v/{volume}/", place.clone())
        .route("/v/{volume}/{*path}", place)
        .route(
            &format!("{}/{{volume}}/{{*path}}", crate::place::RAW_PREFIX),
            get(contents),
        )
        .route(
            view::HTMX_URL,
            get(|| async { asset("text/javascript", HTMX) }),
        )
        .route(view::STYLE_URL, get(|| async { asset("text/css", STYLE) }))
        .layer(middleware::from_fn(same_site))
        .with_state(App {
            id,
            volumes: Arc::new(volumes),
        }))
}

fn asset(content_type: &'static str, body: &'static str) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, content_type)], body)
}

/// Refuses a write that the browser sent from a page of a different site.
/// A form on any page can post files here without permission, and the
/// filer accepts them as writes from this server. A browser tells the
/// origin of a request to an address that it trusts: HTTPS, or the local
/// machine. A request without the header passes. A request from the same
/// site but a different origin (`same-site`) is refused.
async fn same_site(request: Request, next: Next) -> Response {
    let reads = [Method::GET, Method::HEAD, Method::OPTIONS].contains(request.method());
    let from = request.headers().get(SEC_FETCH_SITE);
    if reads || from.is_none_or(|from| from == "same-origin" || from == "none") {
        next.run(request).await
    } else {
        Error::CrossSite.into_response()
    }
}

/// The data that the rename form submits.
#[derive(Debug, Deserialize)]
struct NameForm {
    name: String,
}

/// The data that the new-directory and new-file forms submit.
#[derive(Debug, Deserialize)]
struct NewForm {
    name: String,
    kind: New,
}

/// What a new-entry form makes.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum New {
    Dir,
    /// An empty file.
    File,
}

impl New {
    /// The value of the form field.
    pub fn as_str(self) -> &'static str {
        match self {
            New::Dir => "dir",
            New::File => "file",
        }
    }
}

/// `typed` as a valid file name.
fn name_of(typed: &str) -> Result<Name, Error> {
    Name::try_new(typed)
        .map_err(|_| Error::Invalid(format!("`{typed}` is not a name a file can have")))
}

/// How a page shows a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    /// The usual page.
    Show,
    /// The text of a file, in the editor.
    Edit,
}

impl Look {
    /// The URL of `place` in this look.
    fn url(self, place: &Place) -> String {
        match self {
            Look::Show => place.url(),
            Look::Edit => place.edit_url(),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Look {
    type Rejection = std::convert::Infallible;

    /// `Edit` if the query has the key `edit`.
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        let edit = parts.uri.query().is_some_and(|query| {
            query
                .split('&')
                .any(|pair| pair.split('=').next() == Some(crate::place::EDIT_QUERY))
        });
        Ok(if edit { Look::Edit } else { Look::Show })
    }
}

async fn home(State(app): State<App>, frame: Frame) -> Response {
    frame.render(
        StatusCode::OK,
        app.page(None, "lotusfsweb".into(), view::home(&app.id)),
    )
}

async fn browse(State(app): State<App>, frame: Frame, place: Place, look: Look) -> Response {
    app.show(&frame, &place, look, None).await
}

async fn contents(State(app): State<App>, place: Place, headers: HeaderMap) -> Response {
    let found = async {
        let session = app.session(&place)?;
        let attr = walk(session, place.names()).await?;
        match attr.kind {
            Kind::File => Ok((session.clone(), attr)),
            Kind::Dir => Err(Error::Invalid(format!("{place} is a directory"))),
            Kind::Symlink => Err(Error::Invalid(format!(
                "{place} is a symlink, which the filer never follows"
            ))),
        }
    }
    .await;
    match found {
        Ok((session, attr)) => raw::respond(session, &attr, place.name(), &headers),
        Err(error) => app.fail(&Frame::Document, Some(&place), &error),
    }
}

async fn add(State(app): State<App>, frame: Frame, place: Place, request: Request) -> Response {
    let is_upload = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|kind| kind.to_str().ok())
        .is_some_and(|kind| kind.starts_with("multipart/form-data"));
    let added = async {
        let session = app.session(&place)?;
        if is_upload {
            let form = Multipart::from_request(request, &())
                .await
                .map_err(|e| Error::BadRequest(e.body_text()))?;
            let dir = walk(session, place.names()).await?;
            let stored = upload::receive(session, dir.node, form).await?;
            let notice = format!("Uploaded {} to {place}", upload::listed(&stored));
            Ok((notice, place.clone(), Look::Show))
        } else {
            let form: NewForm = small_form(request, FORM_MAX).await?;
            let name = name_of(&form.name)?;
            let dir = walk(session, place.names()).await?;
            let made = place.child(name.clone());
            let notice = format!("Made {made}");
            match form.kind {
                New::Dir => {
                    session
                        .attr(Op::Mkdir(Mkdir {
                            parent: dir.node,
                            name,
                            mode: DIR_MODE,
                        }))
                        .await?;
                    Ok((notice, place.clone(), Look::Show))
                }
                New::File => {
                    session
                        .attr(Op::Create(Create {
                            parent: dir.node,
                            name,
                            mode: upload::FILE_MODE,
                            exclusive: true,
                        }))
                        .await?;
                    Ok((notice, made, Look::Edit))
                }
            }
        }
    }
    .await;
    match added {
        Ok((notice, destination, look)) => {
            app.landed(frame, &place, &destination, look, &notice).await
        }
        Err(error) => app.fail(&frame, Some(&place), &error),
    }
}

async fn rename(State(app): State<App>, frame: Frame, place: Place, request: Request) -> Response {
    let renamed = async {
        let session = app.session(&place)?;
        let to = name_of(&small_form::<NameForm>(request, FORM_MAX).await?.name)?;
        let (parent, from) = place
            .split()
            .ok_or_else(|| Error::Invalid("a volume's root has no name to change".into()))?;
        if to == *from {
            return Err(Error::Invalid(format!("{place} is already named `{to}`")));
        }
        let dir = walk(session, parent.names()).await?;
        // A rename replaces the entry at the destination. From a page, a
        // typing error could thus delete a file.
        if upload::find(session, dir.node, &to).await?.is_some() {
            return Err(Error::Filer(filer_client::Error::Op(Errno::Exists)));
        }
        session
            .done(Op::Rename(Rename {
                parent: dir.node,
                name: from.clone(),
                new_parent: dir.node,
                new_name: to.clone(),
            }))
            .await?;
        let moved = parent.child(to);
        Ok((format!("Renamed {place} to {moved}"), moved))
    }
    .await;
    match renamed {
        Ok((notice, moved)) => app.landed(frame, &place, &moved, Look::Show, &notice).await,
        Err(error) => app.fail(&frame, Some(&place), &error),
    }
}

async fn remove(State(app): State<App>, frame: Frame, place: Place) -> Response {
    let removed = async {
        let session = app.session(&place)?;
        let (parent, name) = place
            .split()
            .ok_or_else(|| Error::Invalid("a volume's root cannot be deleted".into()))?;
        let dir = walk(session, parent.names()).await?;
        let (parent_node, name) = (dir.node, name.clone());
        let op = match upload::lookup(session, parent_node, &name).await?.kind {
            Kind::Dir => Op::Rmdir(Rmdir {
                parent: parent_node,
                name,
            }),
            Kind::File | Kind::Symlink => Op::Unlink(Unlink {
                parent: parent_node,
                name,
            }),
        };
        session.done(op).await?;
        Ok::<_, Error>(parent)
    }
    .await;
    match removed {
        Ok(parent) => {
            let notice = format!("Deleted {place}");
            app.landed(frame, &place, &parent, Look::Show, &notice)
                .await
        }
        Err(error) => app.fail(&frame, Some(&place), &error),
    }
}

/// Replaces the file at `place` with the text of the editor. If the save
/// fails, the editor shows the text again with the failure, so that the
/// text is not lost.
async fn save(State(app): State<App>, frame: Frame, place: Place, request: Request) -> Response {
    let mut draft: Draft = match small_form(request, EDIT_FORM_MAX).await {
        Ok(draft) => draft,
        Err(error) => return app.fail(&frame, Some(&place), &error),
    };
    let saved = async {
        let session = app.session(&place)?;
        let (parent, name) = place
            .split()
            .ok_or_else(|| Error::Invalid("a volume's root is a directory".into()))?;
        let dir = walk(session, parent.names()).await?;
        let now = upload::find(session, dir.node, name).await?;
        if let Some(attr) = &now
            && attr.kind != Kind::File
        {
            return Err(Error::Invalid(format!("{place} is not a file")));
        }
        let now = edit::version(now.as_ref());
        if now != draft.was {
            // A second save replaces the file that is there now.
            draft.was = now;
            return Err(Error::Changed(place.to_string()));
        }
        let text = draft.endings.apply(&draft.contents);
        if text.len() as u64 > EDIT_MAX {
            return Err(Error::Invalid(format!(
                "the text is larger than {}, the most that the editor saves",
                view::size(EDIT_MAX)
            )));
        }
        upload::replace(session, dir.node, name, text.as_bytes()).await
    }
    .await;
    match saved {
        Ok(()) => {
            let notice = format!("Saved {place}");
            app.landed(frame, &place, &place, Look::Edit, &notice).await
        }
        Err(error) => app.refused_draft(&frame, &place, &draft, &error).await,
    }
}

/// Reads a form that is not an upload. This function reads the body itself,
/// with the size limit `max`, because the route accepts uploads and thus has
/// no limit.
async fn small_form<T: DeserializeOwned>(request: Request, max: usize) -> Result<T, Error> {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, max)
        .await
        .map_err(|_| Error::BadRequest("the form is too large, or was cut off".into()))?;
    Form::<T>::from_request(Request::from_parts(parts, Body::from(body)), &())
        .await
        .map(|Form(form)| form)
        .map_err(|e| Error::BadRequest(e.body_text()))
}

/// The node at the end of `names`, found from the root of the volume.
async fn walk(session: &Session, names: &[Name]) -> Result<Attr, Error> {
    let mut at = session
        .attr(Op::GetAttr(GetAttr { node: NodeId::ROOT }))
        .await?;
    for name in names {
        at = upload::lookup(session, at.node, name).await?;
    }
    Ok(at)
}

/// Returns `response` with a header that changes the URL of the browser to
/// `url`.
fn pushed(mut response: Response, url: &str) -> Response {
    let url = HeaderValue::from_str(url).expect("a percent-encoded URL is ASCII");
    response.headers_mut().insert(HX_PUSH_URL, url);
    response
}

impl App {
    /// The session for the volume of `place`.
    fn session(&self, place: &Place) -> Result<&Arc<Session>, Error> {
        self.volumes
            .get(place.volume())
            .ok_or_else(|| Error::NoSuchVolume(place.volume().clone()))
    }

    fn page<'a>(
        &'a self,
        active: Option<&'a VolumeName>,
        title: String,
        pane: maud::Markup,
    ) -> Page<'a> {
        Page {
            volumes: self.volumes.keys().collect(),
            active,
            title,
            pane,
        }
    }

    /// The contents of `place`, and the mode that the filer gives this client.
    async fn read(&self, place: &Place) -> Result<(Attr, Held, Mode), Error> {
        let session = self.session(place)?;
        let attr = walk(session, place.names()).await?;
        let held = match attr.kind {
            Kind::Dir => Held::Dir(session.list(attr.node).await?),
            Kind::File => {
                let preview = preview(session, &attr).await?;
                // A file above the preview size is not read here. The
                // editor finds out whether it is text.
                let editable = attr.size == 0
                    || preview.is_some()
                    || (PREVIEW_MAX < attr.size && attr.size <= EDIT_MAX);
                Held::File { preview, editable }
            }
            Kind::Symlink => Held::Symlink {
                target: session
                    .link_target(Op::ReadLink(ReadLink { node: attr.node }))
                    .await?,
            },
        };
        // The walk already connected. This gets the mode from the welcome.
        let mode = session.connect().await?;
        Ok((attr, held, mode))
    }

    /// The text of the file at `place`, and the mode that the filer gives
    /// this client.
    async fn read_text(&self, place: &Place) -> Result<(Draft, Mode), Error> {
        let session = self.session(place)?;
        let attr = walk(session, place.names()).await?;
        if attr.kind != Kind::File {
            return Err(Error::Invalid(format!(
                "{place} is not a file, so the editor cannot open it"
            )));
        }
        let text = edit::read(session, place, &attr).await?;
        let mode = session.connect().await?;
        Ok((Draft::opened(&attr, text), mode))
    }

    /// The current contents of `place` in `look`, with `notice` above them.
    async fn show(
        &self,
        frame: &Frame,
        place: &Place,
        look: Look,
        notice: Option<&str>,
    ) -> Response {
        if look == Look::Edit {
            return match self.read_text(place).await {
                Ok((draft, mode)) => self.editor(frame, place, &draft, mode, notice, None),
                Err(error) => self.fail(frame, Some(place), &error),
            };
        }
        match self.read(place).await {
            Ok((attr, held, mode)) => frame.render(
                StatusCode::OK,
                self.page(
                    Some(place.volume()),
                    format!("{place} · lotusfsweb"),
                    view::place_pane(place, &attr, &held, mode, notice),
                ),
            ),
            Err(error) => self.fail(frame, Some(place), &error),
        }
    }

    /// The page that the browser shows after a write on `from`: `destination`,
    /// with `notice`. A plain form submission is redirected there, so a
    /// reload does not repeat the write.
    async fn landed(
        &self,
        frame: Frame,
        from: &Place,
        destination: &Place,
        look: Look,
        notice: &str,
    ) -> Response {
        tracing::info!(notice, "written");
        let url = look.url(destination);
        match frame {
            Frame::Document => Redirect::to(&url).into_response(),
            Frame::Pane { .. } => {
                // A push of the URL that the browser already shows makes a
                // duplicate history entry.
                let already_there = frame.shows(&url) || destination == from;
                let response = self.show(&frame, destination, look, Some(notice)).await;
                if already_there {
                    response
                } else {
                    pushed(response, &url)
                }
            }
        }
    }

    /// `draft` in the editor of `place`, with `notice` or `error` above it.
    fn editor(
        &self,
        frame: &Frame,
        place: &Place,
        draft: &Draft,
        mode: Mode,
        notice: Option<&str>,
        error: Option<&Error>,
    ) -> Response {
        let status = error.map_or(StatusCode::OK, Error::status);
        let error = error.map(Error::describe);
        frame.render(
            status,
            self.page(
                Some(place.volume()),
                format!("{place} · lotusfsweb"),
                view::editor_pane(place, draft, mode, notice, error.as_deref()),
            ),
        )
    }

    /// The editor of `place` with `draft`, after a save that failed with
    /// `error`.
    async fn refused_draft(
        &self,
        frame: &Frame,
        place: &Place,
        draft: &Draft,
        error: &Error,
    ) -> Response {
        tracing::warn!(%place, error = %error.describe(), "save refused");
        // The save was refused, so the mode is known only if the filer is
        // there. A client that may write sent the save.
        let mode = match self.session(place) {
            Ok(session) => session.connect().await.unwrap_or(Mode::ReadWrite),
            Err(_) => Mode::ReadWrite,
        };
        self.editor(frame, place, draft, mode, None, Some(error))
    }

    /// Shows `error` in the pane, at `place` if the request had a place.
    fn fail(&self, frame: &Frame, place: Option<&Place>, error: &Error) -> Response {
        let status = error.status();
        let described = error.describe();
        tracing::warn!(place = place.map(ToString::to_string), error = %described, "refused");
        // An operator fixes this failure outside this page, with this
        // device id. It is the only such failure.
        let message = if error.is_not_permitted() {
            format!(
                "{described}. To admit this page, list its device id under the volume's \
                 allowed_clients in the ledger: {}",
                self.id
            )
        } else {
            described
        };
        frame.render(
            status,
            self.page(
                place.map(Place::volume),
                format!("{} · lotusfsweb", status.as_u16()),
                view::error_pane(place, status, &message),
            ),
        )
    }
}

/// The contents of the file that `attr` describes, if they are short and
/// are text.
async fn preview(session: &Session, attr: &Attr) -> Result<Option<String>, Error> {
    if attr.size == 0 || attr.size > PREVIEW_MAX {
        return Ok(None);
    }
    let data = session
        .data(Op::Read(Read {
            node: attr.node,
            offset: 0,
            len: PREVIEW_MAX as u32,
        }))
        .await?;
    Ok(String::from_utf8(data.into_vec())
        .ok()
        .filter(|text| !text.contains('\0')))
}
