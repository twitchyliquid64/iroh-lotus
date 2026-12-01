//! The server: its routes, and what each does on a volume.
//!
//! Every place on a volume has one URL, `/v/<volume>[/<path>]`, and the
//! HTTP method says what happens there: `GET` shows it, `POST` adds an
//! entry to the directory it is — the files of a multipart form, or the
//! directory an ordinary form names — `PATCH` gives it another name, and
//! `DELETE` removes it. `/raw/<volume>/<path>` is a file's contents.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, Form, FromRequest, Multipart, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use filer_client::{
    Session, Ticket,
    proto::{
        Mode, VolumeName,
        fs::{
            Attr, Errno, GetAttr, Kind, Mkdir, Name, NodeId, Read, ReadLink, Rename, Request as Op,
            Rmdir, Unlink,
        },
    },
};
use iroh::Endpoint;
use serde::Deserialize;

use crate::{
    Error, Place,
    frame::Frame,
    raw, upload,
    view::{self, Held, Page},
};

const HTMX: &str = include_str!("../static/htmx.min.js");
const STYLE: &str = include_str!("../static/style.css");

/// The response header that moves the browser's URL after a write.
const HX_PUSH_URL: HeaderName = HeaderName::from_static("hx-push-url");

/// Where a browser says how the page that sent a request relates to here.
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");

/// Where every volume is reached from.
const HOME_URL: &str = "/";

/// The most a form that is not an upload may weigh: a name is 255 bytes.
const FORM_MAX: usize = 16 * 1024;

/// The longest file a page shows the contents of.
const PREVIEW_MAX: u64 = 64 * 1024;

/// The permissions a new directory is given, as `mkdir` gives one under
/// the usual umask.
const DIR_MODE: u32 = 0o755;

/// Two tickets handed to one server name the same volume.
#[derive(Debug, thiserror::Error)]
#[error("two tickets name the volume `{0}`; a volume is served from one filer")]
pub struct DuplicateVolume(VolumeName);

#[derive(Debug, Clone)]
struct App {
    /// The endpoint id the filers know this server by.
    id: Arc<str>,
    volumes: Arc<BTreeMap<VolumeName, Arc<Session>>>,
}

/// The whole server: the volumes `tickets` name, each reached from
/// `endpoint`. Nothing is dialled until a volume is first browsed.
pub fn router(
    endpoint: Endpoint,
    tickets: impl IntoIterator<Item = Ticket>,
) -> Result<Router, DuplicateVolume> {
    let id: Arc<str> = endpoint.id().to_z32().into();
    let volumes = tickets
        .into_iter()
        .try_fold(BTreeMap::new(), |mut volumes, ticket| {
            let volume = ticket.volume.clone();
            let session = Arc::new(Session::new(endpoint.clone(), ticket));
            match volumes.insert(volume.clone(), session) {
                None => Ok(volumes),
                Some(_) => Err(DuplicateVolume(volume)),
            }
        })?;

    // An upload is as large as the file is: the volume says when to stop.
    let place = get(browse)
        .post(add)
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

/// Refuses a write another site's page had the browser send. A form on
/// any page can post files here without asking, and the filer would take
/// them as this server's own; a browser says where a request came from
/// (to an address it trusts to hear it: HTTPS, or the machine itself).
async fn same_site(request: Request, next: Next) -> Response {
    let reads = [Method::GET, Method::HEAD, Method::OPTIONS].contains(request.method());
    let from = request.headers().get(SEC_FETCH_SITE);
    if reads || from.is_none_or(|from| from == "same-origin" || from == "none") {
        next.run(request).await
    } else {
        Error::CrossSite.into_response()
    }
}

/// What the new-directory and rename forms submit.
#[derive(Debug, Deserialize)]
struct NameForm {
    name: String,
}

impl NameForm {
    /// The name typed, as a file can have it.
    fn name(&self) -> Result<Name, Error> {
        Name::try_new(self.name.as_str())
            .map_err(|_| Error::Invalid(format!("`{}` is not a name a file can have", self.name)))
    }
}

async fn home(State(app): State<App>, frame: Frame) -> Response {
    frame.render(
        StatusCode::OK,
        app.page(None, "lotusfsweb".into(), view::home(&app.id)),
    )
}

async fn browse(State(app): State<App>, frame: Frame, place: Place) -> Response {
    app.show(&frame, &place, None).await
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
            Ok(format!("Uploaded {} to {place}", upload::listed(&stored)))
        } else {
            let name = small_form(request).await?.name()?;
            let dir = walk(session, place.names()).await?;
            session
                .attr(Op::Mkdir(Mkdir {
                    parent: dir.node,
                    name: name.clone(),
                    mode: DIR_MODE,
                }))
                .await?;
            Ok(format!("Made {}", place.child(name)))
        }
    }
    .await;
    match added {
        Ok(notice) => app.landed(frame, &place, &place, &notice).await,
        Err(error) => app.fail(&frame, Some(&place), &error),
    }
}

async fn rename(State(app): State<App>, frame: Frame, place: Place, request: Request) -> Response {
    let renamed = async {
        let session = app.session(&place)?;
        let to = small_form(request).await?.name()?;
        let (parent, from) = place
            .split()
            .ok_or_else(|| Error::Invalid("a volume's root has no name to change".into()))?;
        if to == *from {
            return Err(Error::Invalid(format!("{place} is already named `{to}`")));
        }
        let dir = walk(session, parent.names()).await?;
        // A rename replaces what is there; from a page that would be a
        // file lost to a slip of the keyboard.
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
        Ok((notice, moved)) => app.landed(frame, &place, &moved, &notice).await,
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
            app.landed(frame, &place, &parent, &notice).await
        }
        Err(error) => app.fail(&frame, Some(&place), &error),
    }
}

/// Reads the form a new-directory or rename request carries. Read by
/// hand, to a bound of its own: the route takes uploads, so it has none.
async fn small_form(request: Request) -> Result<NameForm, Error> {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, FORM_MAX)
        .await
        .map_err(|_| Error::BadRequest("the form is too large, or was cut off".into()))?;
    Form::<NameForm>::from_request(Request::from_parts(parts, Body::from(body)), &())
        .await
        .map(|Form(form)| form)
        .map_err(|e| Error::BadRequest(e.body_text()))
}

/// The node at the end of `names`, walked down from the volume's root.
async fn walk(session: &Session, names: &[Name]) -> Result<Attr, Error> {
    let mut at = session
        .attr(Op::GetAttr(GetAttr { node: NodeId::ROOT }))
        .await?;
    for name in names {
        at = upload::lookup(session, at.node, name).await?;
    }
    Ok(at)
}

/// `response` with the browser's URL moved to `url`.
fn pushed(mut response: Response, url: &str) -> Response {
    let url = HeaderValue::from_str(url).expect("a percent-encoded URL is ASCII");
    response.headers_mut().insert(HX_PUSH_URL, url);
    response
}

impl App {
    /// The session for the volume `place` is on.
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

    /// What `place` holds and what the filer lets this client do there.
    async fn read(&self, place: &Place) -> Result<(Attr, Held, Mode), Error> {
        let session = self.session(place)?;
        let attr = walk(session, place.names()).await?;
        let held = match attr.kind {
            Kind::Dir => Held::Dir(session.list(attr.node).await?),
            Kind::File => Held::File {
                preview: preview(session, &attr).await?,
            },
            Kind::Symlink => Held::Symlink {
                target: session
                    .link_target(Op::ReadLink(ReadLink { node: attr.node }))
                    .await?,
            },
        };
        // Already connected by the walk: the mode it was welcomed at.
        let mode = session.connect().await?;
        Ok((attr, held, mode))
    }

    /// What `place` holds, read now, with `notice` above it.
    async fn show(&self, frame: &Frame, place: &Place, notice: Option<&str>) -> Response {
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

    /// Where a write on `from` leaves the browser: at `destination`,
    /// reading `notice`. A plain form submission is redirected there, so
    /// a reload never repeats the write.
    async fn landed(
        &self,
        frame: Frame,
        from: &Place,
        destination: &Place,
        notice: &str,
    ) -> Response {
        tracing::info!(notice, "written");
        let url = destination.url();
        match frame {
            Frame::Document => Redirect::to(&url).into_response(),
            Frame::Pane { .. } => {
                // Pushing the URL the browser already shows would leave a
                // duplicate history entry.
                let already_there = frame.shows(&url) || destination == from;
                let response = self.show(&frame, destination, Some(notice)).await;
                if already_there {
                    response
                } else {
                    pushed(response, &url)
                }
            }
        }
    }

    /// `error`, in the pane, at `place` when the request had one.
    fn fail(&self, frame: &Frame, place: Option<&Place>, error: &Error) -> Response {
        let status = error.status();
        let described = error.describe();
        tracing::warn!(place = place.map(ToString::to_string), error = %described, "refused");
        // The one failure an operator fixes elsewhere, with this to hand.
        let message = if error.is_not_permitted() {
            format!(
                "{described}. To admit this page, list its endpoint id under the volume's \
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

/// The contents of the file `attr` describes, where they are short and
/// text.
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
