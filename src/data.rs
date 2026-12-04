//! What `fetch` and `download` take and return.

use std::path::PathBuf;
use std::time::Duration;

use http::HeaderMap;
use serde::de::DeserializeOwned;

use crate::DestinationPolicy;

/// How `fetch` / `download` run: caps, headers, redirects and the policy.
///
/// ```
/// use std::time::Duration;
/// use safe_fetch_for_rust_laravel::data::FetchOptions;
///
/// let options = FetchOptions::new()
///     .max_bytes(1_048_576)
///     .timeout(Duration::from_secs(10))
///     .accept("application/json")
///     .header("X-Api-Key", "secret")
///     .follow_redirects(true);
/// # let _ = options;
/// ```
///
/// Its `Debug` shows the header names only, never their values (a credential).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FetchOptions {
    /// The byte cap (`SAFE_FETCH_MAX_BYTES` when `None`); a longer body fails `too_large`.
    pub max_bytes: Option<u64>,
    /// The time limit, 1–600 seconds (`SAFE_FETCH_TIMEOUT` when `None`).
    pub timeout: Option<Duration>,
    /// The `Accept` header.
    pub accept: Option<String>,
    /// More headers. A `Host` header is refused: the host is the vetted one, always.
    pub headers: Vec<(String, String)>,
    /// Follow redirects or not; `None` follows the policy. Followed GETs keep their method, so
    /// all five redirect statuses are followed unless the policy names some.
    pub follow_redirects: Option<bool>,
    /// The policy; `None` is the configured one.
    pub policy: Option<DestinationPolicy>,
}

impl std::fmt::Debug for FetchOptions {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FetchOptions")
            .field("max_bytes", &self.max_bytes)
            .field("timeout", &self.timeout)
            .field("accept", &self.accept)
            .field("headers", &crate::request::header_names(&self.headers))
            .field("follow_redirects", &self.follow_redirects)
            .field("policy", &self.policy)
            .finish()
    }
}

impl FetchOptions {
    /// The defaults: the configured caps and policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// The byte cap.
    #[must_use]
    pub fn max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = Some(bytes);
        self
    }

    /// The time limit.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The `Accept` header.
    #[must_use]
    pub fn accept(mut self, content_type: impl Into<String>) -> Self {
        self.accept = Some(content_type.into());
        self
    }

    /// One more header.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Follow redirects, or not, whatever the policy says.
    #[must_use]
    pub fn follow_redirects(mut self, follow: bool) -> Self {
        self.follow_redirects = Some(follow);
        self
    }

    /// The policy.
    #[must_use]
    pub fn policy(mut self, policy: DestinationPolicy) -> Self {
        self.policy = Some(policy);
        self
    }
}

/// A `fetch` answer: always 2xx, the whole body within the cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedResponse {
    /// The status.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
    /// The `Content-Type`, when the server sent one.
    pub content_type: Option<String>,
    /// The URL that answered (the last hop's, canonical).
    pub url: String,
    /// The answer's headers.
    pub headers: HeaderMap,
}

impl FetchedResponse {
    /// The body as text (invalid UTF-8 replaced).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body decoded from JSON.
    ///
    /// # Errors
    ///
    /// When the body is not JSON of that shape.
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }

    /// A header's first value (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

/// A `download` result: the body is in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedFile {
    /// The status.
    pub status: u16,
    /// The path written (as given; a symlink is written through).
    pub path: PathBuf,
    /// The bytes written.
    pub bytes: u64,
    /// The `Content-Type`, when the server sent one.
    pub content_type: Option<String>,
    /// The URL that answered (the last hop's, canonical).
    pub url: String,
    /// The answer's headers.
    pub headers: HeaderMap,
}

impl DownloadedFile {
    /// A header's first value (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

pub(crate) fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}
