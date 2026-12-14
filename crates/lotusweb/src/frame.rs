//! How much of a page a request wants back.

use std::convert::Infallible;

use axum::{
    extract::FromRequestParts,
    http::{StatusCode, header::HeaderMap, request::Parts},
    response::{IntoResponse, Response},
};

use crate::view::{self, Page};

/// The htmx request headers a frame is read from.
const HX_REQUEST: &str = "hx-request";
const HX_HISTORY_RESTORE: &str = "hx-history-restore-request";
const HX_CURRENT_URL: &str = "hx-current-url";

/// Whether the response to a request is the whole document or only the main
/// pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// The whole document. It is for a plain navigation, or for htmx when it
    /// restores history: htmx fetches the page again and selects the parts it
    /// needs.
    Document,
    /// The main pane, with the sidebar sent out of band. An htmx link or form
    /// swaps this in.
    Pane {
        /// The path that the browser shows, if htmx sent it.
        current: Option<String>,
    },
}

impl Frame {
    fn from_headers(headers: &HeaderMap) -> Self {
        let is_true = |name| headers.get(name).is_some_and(|value| value == "true");
        if is_true(HX_REQUEST) && !is_true(HX_HISTORY_RESTORE) {
            let current = headers
                .get(HX_CURRENT_URL)
                .and_then(|value| value.to_str().ok())
                .and_then(path_of)
                .map(str::to_owned);
            Frame::Pane { current }
        } else {
            Frame::Document
        }
    }

    /// Whether the browser already shows `path`, according to the htmx headers.
    pub fn shows(&self, path: &str) -> bool {
        matches!(self, Frame::Pane { current: Some(current) } if current == path)
    }

    /// Renders `page` in the form that this frame requires.
    pub fn render(&self, status: StatusCode, page: Page<'_>) -> Response {
        let markup = match self {
            Frame::Document => view::document(page),
            Frame::Pane { .. } => view::fragment(page),
        };
        (status, markup).into_response()
    }
}

/// The path of an absolute URL, without the query and fragment.
fn path_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = &rest[rest.find('/')?..];
    Some(path.split(['?', '#']).next().unwrap_or(path))
}

impl<S: Send + Sync> FromRequestParts<S> for Frame {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Frame::from_headers(&parts.headers))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| {
                (
                    axum::http::HeaderName::from_static(name),
                    value.parse().unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn a_plain_navigation_gets_the_document() {
        assert_eq!(Frame::from_headers(&headers(&[])), Frame::Document);
    }

    #[test]
    fn an_htmx_request_gets_the_pane() {
        assert_eq!(
            Frame::from_headers(&headers(&[(HX_REQUEST, "true")])),
            Frame::Pane { current: None }
        );
    }

    #[test]
    fn the_pane_knows_where_the_browser_is() {
        let frame = Frame::from_headers(&headers(&[
            (HX_REQUEST, "true"),
            (HX_CURRENT_URL, "http://localhost:8080/ns/cfg?x=1#top"),
        ]));
        assert!(frame.shows("/ns/cfg"));
        assert!(!frame.shows("/ns/cfg/host"));
        assert!(!Frame::Document.shows("/ns/cfg"));
    }

    /// htmx restores history: it fetches the whole page and selects the body
    /// from it. A fragment does not contain the body for htmx to select.
    #[test]
    fn a_history_restore_gets_the_document() {
        assert_eq!(
            Frame::from_headers(&headers(&[
                (HX_REQUEST, "true"),
                (HX_HISTORY_RESTORE, "true")
            ])),
            Frame::Document
        );
    }
}
