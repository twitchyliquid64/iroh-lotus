//! The server: its routes, and the daemon requests that each route makes.
//!
//! Each location has one URL, `/ns/<namespace>[/<path>]`. The HTTP method
//! selects the operation:
//!  - `GET` shows the location.
//!  - `PUT` replaces its value.
//!  - `POST` adds an entry inside it.
//!  - `PATCH` amends it in place. It adds to an integer, moves a map entry to
//!    another key, or sets the password of an `auth.users.<user>` entry.
//!  - `DELETE` removes it.
//!
//! `/chain` shows the canonical chain, bounded by its query string. `/peers`
//! shows the state of the connections from this node to the rest of the
//! cluster.

use axum::{
    Router,
    extract::{Form, Query, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use lotus_sdk::{
    Client, GetEnvelopes, NamespaceKey, Schema, Subkey, SubkeyPath, Value, Written,
    schema::{RESERVED_PREFIX, SCHEMA_KEY},
};
use serde::Deserialize;

use crate::{
    Error, Location,
    chain::{self, Walk},
    form::{self, Fields},
    frame::Frame,
    json,
    known::{self, Known},
    password, peers,
    view::{self, Active, Page, Sidebar},
};

const HTMX: &str = include_str!("../static/htmx.min.js");
const STYLE: &str = include_str!("../static/style.css");

/// The response header that changes the URL in the browser after a write.
const HX_PUSH_URL: HeaderName = HeaderName::from_static("hx-push-url");

/// The URL of the home pane, which shows the whole ledger.
const HOME_URL: &str = "/";

#[derive(Debug, Clone)]
struct App {
    client: Client,
}

/// The whole server, over the daemon at `client`.
pub fn router(client: Client) -> Router {
    let location = get(browse)
        .put(replace)
        .post(insert)
        .patch(amend)
        .delete(remove);
    Router::new()
        .route(HOME_URL, get(home))
        .route(chain::CHAIN_URL, get(show_chain))
        .route(peers::PEERS_URL, get(show_peers))
        .route(view::CREATE_URL, post(create))
        .route("/ns/{key}", location.clone())
        .route("/ns/{key}/{*path}", location)
        .route(
            view::HTMX_URL,
            get(|| async { asset("text/javascript", HTMX) }),
        )
        .route(view::STYLE_URL, get(|| async { asset("text/css", STYLE) }))
        .with_state(App { client })
}

fn asset(content_type: &'static str, body: &'static str) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, content_type)], body)
}

/// The data that an amend form submits. The field name identifies the form:
///  - the value to add to an integer (negative to subtract),
///  - the new key for a map entry, or
///  - the new password of a user.
#[derive(Deserialize)]
#[serde(untagged)]
enum AmendForm {
    Increment { delta: String },
    Rename { key: String },
    Password { password: String },
}

impl std::fmt::Debug for AmendForm {
    /// Does not show the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Increment { delta } => f.debug_struct("Increment").field("delta", delta).finish(),
            Self::Rename { key } => f.debug_struct("Rename").field("key", key).finish(),
            Self::Password { .. } => f.debug_struct("Password").finish_non_exhaustive(),
        }
    }
}

/// The data that the create-namespace form submits.
#[derive(Debug, Deserialize)]
struct NamespaceForm {
    key: String,
    value: String,
}

/// The bounds of the chain page, as its form submits them. They are read as
/// text, so that the page reports a typing error, not the extractor.
#[derive(Debug, Default, Deserialize)]
struct ChainQuery {
    limit: Option<String>,
    since: Option<String>,
}

async fn home(State(app): State<App>, frame: Frame) -> Response {
    app.home(&frame, None).await
}

async fn browse(State(app): State<App>, frame: Frame, location: Location) -> Response {
    app.show(&frame, &location, None).await
}

async fn show_chain(
    State(app): State<App>,
    frame: Frame,
    Query(query): Query<ChainQuery>,
) -> Response {
    match Walk::parse(query.limit.as_deref(), query.since.as_deref()) {
        Ok(walk) => app.chain(&frame, &walk).await,
        Err(error) => app.fail_at(&frame, Active::Chain, &error).await,
    }
}

async fn show_peers(State(app): State<App>, frame: Frame) -> Response {
    app.peers(&frame).await
}

async fn replace(
    State(app): State<App>,
    frame: Frame,
    location: Location,
    Form(fields): Form<Fields>,
) -> Response {
    let written = async {
        let value = app.submitted(&fields, &location, Target::Itself).await?;
        app.client
            .set(location.key().clone(), location.path().cloned(), value)
            .await
            .map_err(Error::from)
    }
    .await;
    match written {
        Ok(written) => {
            app.landed(
                frame,
                Some(&location),
                Some(&location),
                &wrote(&location, &written),
            )
            .await
        }
        Err(error) => app.fail(&frame, Some(&location), &error).await,
    }
}

async fn insert(
    State(app): State<App>,
    frame: Frame,
    location: Location,
    Form(fields): Form<Fields>,
) -> Response {
    let written = async {
        let value = app.submitted(&fields, &location, Target::Entry).await?;
        match fields.get(form::KEY) {
            Some(key) => {
                let child = location.child(Subkey::Key(key.to_string()));
                let written = app
                    .client
                    .set(child.key().clone(), child.path().cloned(), value)
                    .await?;
                Ok(wrote(&child, &written))
            }
            None => {
                let written = app
                    .client
                    .push(location.key().clone(), location.path().cloned(), value)
                    .await?;
                Ok(format!("Appended to {location}; {}", moved(&written)))
            }
        }
    }
    .await;
    match written {
        Ok(notice) => {
            app.landed(frame, Some(&location), Some(&location), &notice)
                .await
        }
        Err(error) => app.fail(&frame, Some(&location), &error).await,
    }
}

async fn amend(
    State(app): State<App>,
    frame: Frame,
    location: Location,
    Form(form): Form<AmendForm>,
) -> Response {
    match form {
        AmendForm::Increment { delta } => app.increment(frame, location, &delta).await,
        AmendForm::Rename { key } => app.rename(frame, location, key).await,
        AmendForm::Password { password } => app.set_password(frame, location, password).await,
    }
}

async fn create(State(app): State<App>, frame: Frame, Form(form): Form<NamespaceForm>) -> Response {
    let written = async {
        let key = NamespaceKey::try_new(form.key.trim())
            .map_err(|e| Error::Invalid(format!("not a namespace name: {e}")))?;
        let value = parse(&form.value)?;
        let written = app.client.set(key.clone(), None, value).await?;
        Ok((Location::namespace(key), written))
    }
    .await;
    match written {
        Ok((location, written)) => {
            let notice = wrote(&location, &written);
            app.landed(frame, None, Some(&location), &notice).await
        }
        Err(error) => app.fail(&frame, None, &error).await,
    }
}

async fn remove(State(app): State<App>, frame: Frame, location: Location) -> Response {
    let deleted = app
        .client
        .delete(location.key().clone(), location.path().cloned())
        .await
        .map_err(Error::from);
    match deleted {
        Ok(written) => {
            let notice = format!("Deleted {location}; {}", moved(&written));
            app.landed(frame, Some(&location), location.parent().as_ref(), &notice)
                .await
        }
        Err(error) => app.fail(&frame, Some(&location), &error).await,
    }
}

/// Reads form text as a value. A failure is an error in the request.
fn parse(text: &str) -> Result<lotus_sdk::Value, Error> {
    json::parse(text).map_err(|e| Error::Invalid(e.to_string()))
}

fn wrote(location: &Location, written: &Written) -> String {
    format!("Wrote {location}; {}", moved(written))
}

/// The change that a write made to the chain, for a notice.
fn moved(written: &Written) -> String {
    let head: String = written.head.to_hex().as_ref().chars().take(12).collect();
    format!("head {} at {head}", written.outcome)
}

/// Returns `response` with a header that changes the URL in the browser to `url`.
fn pushed(mut response: Response, url: &str) -> Response {
    let url = HeaderValue::from_str(url).expect("a percent-encoded URL is ASCII");
    response.headers_mut().insert(HX_PUSH_URL, url);
    response
}

/// The target of a form at a location.
#[derive(Debug, Clone, Copy)]
enum Target {
    /// The value at the location.
    Itself,
    /// A new entry of the container at the location.
    Entry,
}

impl App {
    /// The schema that the value of `key` must conform to in the ledger, if
    /// there is one. A schema that this build cannot parse counts as no
    /// schema: the pages use JSON, and the ledger still checks every write.
    /// Each request reads the schema again. The server does not keep it.
    async fn schema(&self, key: &NamespaceKey) -> Option<Schema> {
        if key.as_ref().starts_with(RESERVED_PREFIX) {
            return None;
        }
        let schemas = NamespaceKey::try_new(SCHEMA_KEY).expect("the schema namespace is named");
        let entry = SubkeyPath::try_new(vec![Subkey::Key(key.to_string())])
            .expect("built from one segment");
        let read = self.client.read(schemas, Some(entry)).await;
        match read {
            Ok(at) => at.value.and_then(|value| {
                Schema::parse(&value)
                    .inspect_err(
                        |error| tracing::warn!(namespace = %key, %error, "reading the schema"),
                    )
                    .ok()
            }),
            Err(error) => {
                let error = Error::from(error);
                tracing::warn!(namespace = %key, error = %error.describe(), "reading the schema");
                None
            }
        }
    }

    /// The value that a form at `location` submitted. It is the JSON as typed,
    /// or typed fields. The typed fields are read with the schema as it is at
    /// submission. If that schema no longer describes the target, the request
    /// fails.
    async fn submitted(
        &self,
        fields: &Fields,
        location: &Location,
        target: Target,
    ) -> Result<Value, Error> {
        if let Some(text) = fields.get(form::JSON) {
            return parse(text);
        }
        let namespace = self.schema(location.key()).await;
        let held = namespace
            .as_ref()
            .and_then(|namespace| namespace.at(location.segments()));
        let schema = match target {
            Target::Itself => held,
            Target::Entry => held.and_then(known::entry),
        };
        // The schema that the form was drawn from no longer exists.
        let schema = schema.ok_or_else(|| {
            Error::Invalid(format!(
                "the schema no longer types what this form writes at {location}; reload the page"
            ))
        })?;
        form::decode(schema, fields)
    }

    /// The namespace list, or the reason that the daemon could not supply it.
    async fn sidebar(&self) -> Sidebar {
        match self.client.list_namespaces().await {
            Ok(list) => Sidebar::Listed {
                head: list.head,
                namespaces: list.namespaces,
            },
            Err(error) => {
                let error = Error::from(error);
                tracing::warn!(error = %error.describe(), "listing namespaces");
                Sidebar::Unavailable(error.describe())
            }
        }
    }

    async fn home(&self, frame: &Frame, notice: Option<&str>) -> Response {
        let sidebar = self.sidebar().await;
        frame.render(
            StatusCode::OK,
            Page {
                sidebar: &sidebar,
                active: Active::Nothing,
                title: "lotusweb".into(),
                pane: view::home(notice),
            },
        )
    }

    /// The part of the chain that `walk` requests. The range and the
    /// envelopes are two requests, because one connection carries one
    /// request. The chain can change between them. The result can then have
    /// a stale mark, but never a wrong envelope.
    async fn chain(&self, frame: &Frame, walk: &Walk) -> Response {
        let read = async {
            let range = self.client.chain_range().await?;
            let frames = self
                .client
                .envelopes(GetEnvelopes::walk(walk.request()))
                .await?
                .collect()
                .await?;
            Ok::<_, Error>((range, frames))
        }
        .await;
        match read {
            Ok((range, frames)) => {
                let sidebar = self.sidebar().await;
                frame.render(
                    StatusCode::OK,
                    Page {
                        sidebar: &sidebar,
                        active: Active::Chain,
                        title: "chain · lotusweb".into(),
                        pane: chain::pane(walk, &range, &frames),
                    },
                )
            }
            Err(error) => {
                tracing::warn!(error = %error.describe(), "reading the chain");
                self.fail_at(frame, Active::Chain, &error).await
            }
        }
    }

    /// The state of the connections from this node to its peers. A failure is
    /// shown inside the poll, so the page recovers automatically when the
    /// daemon recovers.
    async fn peers(&self, frame: &Frame) -> Response {
        let status = self.client.status().await.map_err(Error::from);
        let sidebar = self.sidebar().await;
        let (code, inner) = match &status {
            Ok(status) => (StatusCode::OK, peers::pane(status)),
            Err(error) => {
                tracing::warn!(error = %error.describe(), "reading the status");
                let code = error.status();
                (code, view::error_pane(None, code, &error.describe()))
            }
        };
        frame.render(
            code,
            Page {
                sidebar: &sidebar,
                active: Active::Peers,
                title: "peers · lotusweb".into(),
                pane: peers::polling(inner),
            },
        )
    }

    /// The current value at `location`, with `notice` above it.
    async fn show(&self, frame: &Frame, location: &Location, notice: Option<&str>) -> Response {
        let read = self
            .client
            .read(location.key().clone(), location.path().cloned())
            .await
            .map_err(Error::from);
        let sidebar = self.sidebar().await;
        let namespace = self.schema(location.key()).await;
        let known = namespace
            .as_ref()
            .and_then(|namespace| Known::locate(namespace, location));
        let (status, pane) = match &read {
            Ok(at) => (
                StatusCode::OK,
                view::value_pane(location, at, known.as_ref(), notice),
            ),
            Err(error) => {
                tracing::warn!(%location, error = %error.describe(), "reading");
                let status = error.status();
                (
                    status,
                    view::error_pane(Some(location), status, &error.describe()),
                )
            }
        };
        frame.render(
            status,
            Page {
                sidebar: &sidebar,
                active: Active::Namespace(location.key()),
                title: format!("{location} · lotusweb"),
                pane,
            },
        )
    }

    async fn increment(&self, frame: Frame, location: Location, delta: &str) -> Response {
        let written = async {
            let delta: i64 = delta
                .trim()
                .parse()
                .map_err(|_| Error::Invalid(format!("`{delta}` is not a whole number to add")))?;
            let written = self
                .client
                .increment(location.key().clone(), location.path().cloned(), delta)
                .await?;
            Ok(format!("Added {delta} to {location}; {}", moved(&written)))
        }
        .await;
        match written {
            Ok(notice) => {
                self.landed(frame, Some(&location), Some(&location), &notice)
                    .await
            }
            Err(error) => self.fail(&frame, Some(&location), &error).await,
        }
    }

    /// Moves the map entry at `location` to the sibling key `key`. The chain
    /// has no move operation. Thus the value is written at the new key, then
    /// deleted at the old key. A failure between the two leaves a copy, but
    /// never loses the value.
    async fn rename(&self, frame: Frame, location: Location, key: String) -> Response {
        let renamed = async {
            let from = location
                .map_key()
                .ok_or_else(|| Error::Invalid(format!("{location} is not a map entry")))?;
            if key.is_empty() {
                return Err(Error::Invalid("a key cannot be empty".into()));
            }
            if key == from {
                return Err(Error::Invalid(format!(
                    "{location} is already named `{key}`"
                )));
            }
            let parent = location.parent().expect("a map entry has a parent");
            let at = self
                .client
                .read(parent.key().clone(), parent.path().cloned())
                .await?;
            let mut fields = match at.value {
                Some(Value::Map(fields)) => fields,
                _ => return Err(Error::Invalid(format!("{parent} is not a map"))),
            };
            let to = parent.child(Subkey::Key(key.clone()));
            if fields.contains_key(&key) {
                return Err(Error::Invalid(format!("{to} already exists")));
            }
            let value = fields
                .remove(from)
                .ok_or_else(|| Error::Invalid(format!("nothing is held at {location}")))?;

            self.client
                .set(to.key().clone(), to.path().cloned(), value)
                .await?;
            let written = self
                .client
                .delete(location.key().clone(), location.path().cloned())
                .await
                .map_err(|e| Error::Halfway {
                    done: format!("copied {location} to {to}"),
                    source: Box::new(Error::from(e)),
                })?;
            let notice = format!("Renamed {location} to {to}; {}", moved(&written));
            Ok((to, notice))
        }
        .await;
        match renamed {
            Ok((to, notice)) => {
                self.landed(frame, Some(&location), Some(&to), &notice)
                    .await
            }
            Err(error) => self.fail(&frame, Some(&location), &error).await,
        }
    }

    /// Writes the argon2id hash of `password` into the user's entry at
    /// `location`, under `password`.
    async fn set_password(&self, frame: Frame, location: Location, password: String) -> Response {
        let written = async {
            let user = location.auth_user().ok_or_else(|| {
                Error::Invalid(format!(
                    "{location} is no user's entry in an `auth.users` map"
                ))
            })?;
            let hashed = password::hash(password).await?;
            let at = location.child(Subkey::Key(password::PASSWORD_KEY.into()));
            let written = self
                .client
                .set(at.key().clone(), at.path().cloned(), Value::String(hashed))
                .await?;
            Ok(format!("Set the password of {user}; {}", moved(&written)))
        }
        .await;
        match written {
            Ok(notice) => {
                self.landed(frame, Some(&location), Some(&location), &notice)
                    .await
            }
            Err(error) => self.fail(&frame, Some(&location), &error).await,
        }
    }

    /// Sends the browser to `destination` after a write on `from`, with
    /// `notice` shown. If `destination` is `None`, the browser goes to the
    /// home pane. A plain form submission is redirected there, so a reload
    /// never repeats the write.
    async fn landed(
        &self,
        frame: Frame,
        from: Option<&Location>,
        destination: Option<&Location>,
        notice: &str,
    ) -> Response {
        tracing::info!(notice, "written");
        let url = destination.map_or_else(|| HOME_URL.to_string(), Location::url);
        match frame {
            Frame::Document => axum::response::Redirect::to(&url).into_response(),
            Frame::Pane { .. } => {
                // Do not push the URL that the browser already shows: that
                // makes a duplicate history entry. For example, after a row
                // is deleted from a table, the browser stays on that page.
                let already_there = frame.shows(&url) || (from.is_some() && destination == from);
                let response = match destination {
                    Some(destination) => self.show(&frame, destination, Some(notice)).await,
                    None => self.home(&frame, Some(notice)).await,
                };
                if already_there {
                    response
                } else {
                    pushed(response, &url)
                }
            }
        }
    }

    /// Shows `error` in the pane, at `location` if the request had a location.
    async fn fail(&self, frame: &Frame, location: Option<&Location>, error: &Error) -> Response {
        tracing::warn!(location = location.map(ToString::to_string), error = %error.describe(), "refused");
        let sidebar = self.sidebar().await;
        let status = error.status();
        frame.render(
            status,
            Page {
                sidebar: &sidebar,
                active: location.map_or(Active::Nothing, |at| Active::Namespace(at.key())),
                title: format!("{} · lotusweb", status.as_u16()),
                pane: view::error_pane(location, status, &error.describe()),
            },
        )
    }

    /// Shows `error` in the pane, with `active` marked in the sidebar. It is
    /// for a page that is not a ledger location.
    async fn fail_at(&self, frame: &Frame, active: Active<'_>, error: &Error) -> Response {
        let sidebar = self.sidebar().await;
        let status = error.status();
        frame.render(
            status,
            Page {
                sidebar: &sidebar,
                active,
                title: format!("{} · lotusweb", status.as_u16()),
                pane: view::error_pane(None, status, &error.describe()),
            },
        )
    }
}
