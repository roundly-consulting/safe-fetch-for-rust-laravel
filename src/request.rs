//! Guarded requests: every hop vetted, its connection pinned to the vetted addresses.
//!
//! A [`GuardedRequest`] is sent on the crate's own [`Client`] (no proxy, no redirects, no retries,
//! a connection pool per request, none of the host client's hooks), one hop at a time. Each hop's
//! URL goes through the guard ([`SafeFetchApi::vet_hop`], so the fake records it); the hop's
//! transport resolves only the vetted host, to only the vetted addresses, so a second DNS answer
//! can't rebind the connection. Redirects are followed by the guard itself, under the policy's
//! [`RedirectPolicy`](crate::RedirectPolicy): the method and body as the status says, credentials
//! dropped on another origin, a downgrade to http refused, the hop count capped. One time budget
//! covers every hop.

use std::error::Error as StdError;
use std::fmt::Write as _;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::{Stream, StreamExt};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use laravel::http::client::{self, Client, StreamedResponse};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::time::Instant;

use crate::cookies::{CookieJar, JarCookie};
use crate::vetted::NotPinned;
use crate::{DestinationPolicy, Reason, SafeFetchApi, SafeFetchError, VettedDestination, Via, data, urls};

/// The header a cut response carries (`Safe-Fetch-Truncated: 1`). One the server sent is
/// stripped: the mark is the guard's alone.
pub const TRUNCATED_HEADER: &str = "Safe-Fetch-Truncated";

/// The time budget of a request that sets none, as Laravel's client has.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Headers sent on to another origin after a redirect; the policy's `forward_headers` add to
/// them. Everything else (credentials above all) stays with the first origin.
const CROSS_ORIGIN_HEADERS: [&str; 7] = [
    "accept",
    "accept-encoding",
    "accept-language",
    "content-type",
    "content-length",
    "content-encoding",
    "user-agent",
];

/// A request to a URL that came from outside, sent through the guard.
///
/// ```ignore
/// use safe_fetch_for_rust_laravel::GuardedRequest;
///
/// let response = GuardedRequest::post(&webhook_url)
///     .json(&payload)
///     .timeout(Duration::from_secs(10))
///     .send()
///     .await?;
/// ```
///
/// Its `Debug` shows the method, the URL's origin and the header names only: a header value (a
/// bearer token, an API key), the body and the URL's path and query (a signed link) never reach a
/// log.
#[derive(Clone)]
pub struct GuardedRequest {
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<(Bytes, String)>,
    invalid: Option<String>,
    policy: Option<DestinationPolicy>,
    timeout: Option<Duration>,
    read_timeout: Option<Duration>,
    via: Via,
    streamed: bool,
    /// The send's cookie jar; `None` when the request turned cookies off.
    cookies: Option<CookieJar>,
}

impl std::fmt::Debug for GuardedRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardedRequest")
            .field("method", &self.method)
            .field("origin", &origin_of(&self.url))
            .field("headers", &header_names(&self.headers))
            .field("body_bytes", &self.body.as_ref().map(|(body, _)| body.len()))
            .field("policy", &self.policy)
            .field("timeout", &self.timeout)
            .field("read_timeout", &self.read_timeout)
            .field("via", &self.via)
            .finish_non_exhaustive()
    }
}

/// The URL's `scheme://host[:port]` for a log line: its path and query may carry a token.
pub(crate) fn origin_of(url: &str) -> String {
    url::Url::parse(url).map_or_else(
        |_| "<unparsable>".to_owned(),
        |parsed| parsed.origin().ascii_serialization(),
    )
}

/// The header names, without their values.
pub(crate) fn header_names(headers: &[(String, String)]) -> Vec<&str> {
    headers.iter().map(|(name, _)| name.as_str()).collect()
}

/// `now + span`, or 99 years from now when that overflows: a huge timeout means
/// "no limit", never a panic.
fn instant_after(now: Instant, span: Duration) -> Instant {
    const FAR: Duration = Duration::from_hours(99 * 365 * 24);
    now.checked_add(span).or_else(|| now.checked_add(FAR)).unwrap_or(now)
}

impl GuardedRequest {
    /// A request with `method` to `url`, under the configured policy.
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self {
            method,
            url: url.into(),
            headers: Vec::new(),
            body: None,
            invalid: None,
            policy: None,
            timeout: None,
            read_timeout: None,
            via: Via::Request,
            streamed: false,
            cookies: Some(CookieJar::default()),
        }
    }

    /// A `GET` request.
    pub fn get(url: impl Into<String>) -> Self {
        Self::new(Method::GET, url)
    }

    /// A `HEAD` request.
    pub fn head(url: impl Into<String>) -> Self {
        Self::new(Method::HEAD, url)
    }

    /// A `POST` request.
    pub fn post(url: impl Into<String>) -> Self {
        Self::new(Method::POST, url)
    }

    /// A `PUT` request.
    pub fn put(url: impl Into<String>) -> Self {
        Self::new(Method::PUT, url)
    }

    /// A `PATCH` request.
    pub fn patch(url: impl Into<String>) -> Self {
        Self::new(Method::PATCH, url)
    }

    /// A `DELETE` request.
    pub fn delete(url: impl Into<String>) -> Self {
        Self::new(Method::DELETE, url)
    }

    /// The policy (the configured one otherwise).
    #[must_use]
    pub fn policy(mut self, policy: DestinationPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// A header. A `Host` header is refused when sending: the host is the vetted one, always.
    #[must_use]
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Headers.
    #[must_use]
    pub fn headers<K, V>(mut self, headers: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.headers
            .extend(headers.into_iter().map(|(name, value)| (name.into(), value.into())));
        self
    }

    /// The `Accept` header.
    #[must_use]
    pub fn accept(self, content_type: impl Into<String>) -> Self {
        self.header("Accept", content_type)
    }

    /// A bearer token. Like every credential, it is not sent on to another origin.
    #[must_use]
    pub fn token(self, token: impl AsRef<str>) -> Self {
        self.header("Authorization", format!("Bearer {}", token.as_ref()))
    }

    /// A body of `content_type`.
    #[must_use]
    pub fn body(mut self, body: impl Into<Bytes>, content_type: impl Into<String>) -> Self {
        self.body = Some((body.into(), content_type.into()));
        self
    }

    /// A JSON body.
    #[must_use]
    pub fn json(mut self, body: &impl Serialize) -> Self {
        match serde_json::to_vec(body) {
            Ok(json) => self.body(json, "application/json"),
            Err(error) => {
                self.invalid = Some(format!("The JSON body could not be encoded: {error}."));
                self
            }
        }
    }

    /// A form body (`application/x-www-form-urlencoded`).
    #[must_use]
    pub fn form<K, V>(self, fields: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.body(encoded, "application/x-www-form-urlencoded")
    }

    /// The longest the request may take, every hop and the body included (30 seconds by
    /// default). The policy's limit is a ceiling.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The longest a [stream](Self::stream) may wait for more of its body. The policy's read
    /// timeout is a ceiling.
    #[must_use]
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    /// Starts the send's cookie jar with `cookies` for `domain` and its subdomains (Laravel's
    /// `withCookies($cookies, $domain)`). Every send has a jar: the cookies each hop sets reach the
    /// later hops they match, and [`GuardedResponse::cookies`] lists them.
    #[must_use]
    pub fn with_cookies<K, V>(mut self, cookies: impl IntoIterator<Item = (K, V)>, domain: impl AsRef<str>) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        let cookies = cookies
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect();
        self.cookies = Some(CookieJar::seeded(cookies, domain.as_ref()));
        self
    }

    /// Sends no cookies and keeps none (Laravel's `withOptions(['cookies' => false])`); a `Cookie`
    /// header of the request's own still goes to its own origin.
    #[must_use]
    pub fn without_cookies(mut self) -> Self {
        self.cookies = None;
        self
    }

    #[must_use]
    pub(crate) fn via(mut self, via: Via) -> Self {
        self.via = via;
        self
    }

    pub(crate) fn is_streamed(&self) -> bool {
        self.streamed
    }

    pub(crate) fn policy_given(&self) -> Option<&DestinationPolicy> {
        self.policy.as_ref()
    }

    #[must_use]
    pub(crate) fn streamed(mut self) -> Self {
        self.streamed = true;
        self
    }

    /// The method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The URL as given.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Send it and read the answer. With the policy's `max_response_bytes`, a longer body is cut
    /// there and the answer marked [`truncated`](GuardedResponse::truncated).
    ///
    /// # Errors
    ///
    /// A refusal of any hop, a time budget spent, or a transfer that failed (`connection`,
    /// `tls`, `protocol`); see [`SafeFetchError`]. Outside a running application (the HTTP client
    /// is the application's) [`SafeFetchError::NoApplication`], before any lookup.
    pub async fn send(self) -> Result<GuardedResponse, SafeFetchError> {
        crate::api().await.send(self).await
    }

    /// Send it and return as soon as the answer begins, to read its body as it arrives. With the
    /// policy's `max_response_bytes`, a longer body fails `too_large` (a `Content-Length` over the
    /// cap at once); the read timeout limits each wait for more.
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send) does, before the body is read.
    pub async fn stream(self) -> Result<GuardedStream, SafeFetchError> {
        crate::api().await.stream(self).await
    }
}

/// What [`SendGuardedRequest`](crate::actions::SendGuardedRequest) returns.
#[derive(Debug)]
pub enum Sent {
    /// The answer, its body read.
    Response(GuardedResponse),
    /// The answer, its body still to read.
    Stream(GuardedStream),
}

/// A guarded request's answer, its body read. Its `Debug` shows the URL's origin and the body's
/// length, never the body or the URL's path and query.
#[derive(Clone)]
pub struct GuardedResponse {
    status: StatusCode,
    headers: HeaderMap,
    url: String,
    body: Bytes,
    cookies: Vec<JarCookie>,
}

impl std::fmt::Debug for GuardedResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardedResponse")
            .field("status", &self.status)
            .field("origin", &origin_of(&self.url))
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl GuardedResponse {
    /// The status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Whether the status is 2xx.
    pub fn successful(&self) -> bool {
        self.status.is_success()
    }

    /// The headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// A header's first value (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        data::header(&self.headers, name)
    }

    /// The URL that answered (the last hop's, canonical).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The body.
    pub fn bytes(&self) -> &Bytes {
        &self.body
    }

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

    /// The send's cookie jar: the cookies the request was given and those its hops set (Laravel's
    /// `Response::cookies()`). Empty when the request turned cookies off.
    pub fn cookies(&self) -> &[JarCookie] {
        &self.cookies
    }

    /// Whether the body was cut at the policy's `max_response_bytes`.
    pub fn truncated(&self) -> bool {
        self.header(TRUNCATED_HEADER) == Some("1")
    }
}

type Chunks = Pin<Box<dyn Stream<Item = Result<Bytes, client::Error>> + Send>>;

/// A guarded answer whose body arrives as it is read.
pub struct GuardedStream {
    status: StatusCode,
    headers: HeaderMap,
    vetted: VettedDestination,
    chunks: Chunks,
    cap: Option<u64>,
    received: u64,
    exceeded: bool,
    done: bool,
    read_timeout: Option<Duration>,
    deadline: Instant,
    cookies: Vec<JarCookie>,
}

impl std::fmt::Debug for GuardedStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GuardedStream")
            .field("status", &self.status)
            .field("origin", &origin_of(self.vetted.url()))
            .field("received", &self.received)
            .finish_non_exhaustive()
    }
}

impl GuardedStream {
    /// The status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// Whether the status is 2xx.
    pub fn successful(&self) -> bool {
        self.status.is_success()
    }

    /// The headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// A header's first value (any case).
    pub fn header(&self, name: &str) -> Option<&str> {
        data::header(&self.headers, name)
    }

    /// The URL that answered (the last hop's, canonical).
    pub fn url(&self) -> &str {
        self.vetted.url()
    }

    /// The last hop as the guard vetted it.
    pub fn destination(&self) -> &VettedDestination {
        &self.vetted
    }

    /// The next part of the body; `None` once it ended.
    ///
    /// # Errors
    ///
    /// `too_large` past the cap (the part up to the cap is returned first), `timeout` when the
    /// read timeout or the time budget runs out, `connection`, `tls` or `protocol` when the
    /// transfer breaks.
    pub async fn next_chunk(&mut self) -> Result<Option<Bytes>, SafeFetchError> {
        if self.exceeded {
            self.done = true;
            return Err(self.failed(Reason::TooLarge));
        }
        if self.done {
            return Ok(None);
        }
        let now = Instant::now();
        let mut until = self.deadline;
        if let Some(idle) = self.read_timeout {
            until = until.min(instant_after(now, idle));
        }
        let Ok(next) = tokio::time::timeout_at(until, self.chunks.next()).await else {
            self.done = true;
            return Err(self.failed(Reason::Timeout));
        };
        match next {
            None => {
                self.done = true;
                Ok(None)
            }
            Some(Err(error)) => {
                self.done = true;
                Err(transport_failure(error, self.vetted.url(), self.vetted.host()))
            }
            Some(Ok(mut chunk)) => {
                let size = chunk.len() as u64;
                if let Some(cap) = self.cap
                    && size > cap - self.received
                {
                    self.exceeded = true;
                    let keep = usize::try_from(cap - self.received).unwrap_or(0);
                    chunk.truncate(keep);
                    self.received = cap;
                    if chunk.is_empty() {
                        self.done = true;
                        return Err(self.failed(Reason::TooLarge));
                    }
                    return Ok(Some(chunk));
                }
                self.received += size;
                Ok(Some(chunk))
            }
        }
    }

    /// The whole body.
    ///
    /// # Errors
    ///
    /// As [`next_chunk`](Self::next_chunk) does.
    pub async fn bytes(mut self) -> Result<Bytes, SafeFetchError> {
        let mut body = BytesMut::new();
        while let Some(chunk) = self.next_chunk().await? {
            body.extend_from_slice(&chunk);
        }
        Ok(body.freeze())
    }

    /// The send's cookie jar, as [`GuardedResponse::cookies`].
    pub fn cookies(&self) -> &[JarCookie] {
        &self.cookies
    }

    /// The bytes read so far.
    pub fn received(&self) -> u64 {
        self.received
    }

    fn failed(&self, reason: Reason) -> SafeFetchError {
        SafeFetchError::failed(reason, self.vetted.url(), self.vetted.host())
    }

    pub(crate) fn capped(mut self, cap: Option<u64>) -> Self {
        self.cap = cap;
        self
    }

    /// The body read to the cap: what is past it is dropped and the answer marked truncated.
    pub(crate) async fn into_truncated(mut self, cap: Option<u64>) -> Result<GuardedResponse, SafeFetchError> {
        self.cap = None;
        let mut body = BytesMut::new();
        let mut truncated = false;
        while let Some(chunk) = self.next_chunk().await? {
            match cap {
                Some(cap) if (body.len() + chunk.len()) as u64 > cap => {
                    let keep = usize::try_from(cap).unwrap_or(usize::MAX).saturating_sub(body.len());
                    body.extend_from_slice(&chunk[..keep.min(chunk.len())]);
                    truncated = true;
                    break;
                }
                _ => body.extend_from_slice(&chunk),
            }
        }
        let mut headers = self.headers;
        if truncated {
            headers.insert(TRUNCATED_HEADER, HeaderValue::from_static("1"));
        }
        Ok(GuardedResponse {
            status: self.status,
            headers,
            url: self.vetted.url().to_owned(),
            body: body.freeze(),
            cookies: self.cookies,
        })
    }
}

/// Sends `request` hop by hop through `api`'s guard, and opens the final answer's body.
// The hop loop reads best as one piece, in the PHP middleware's order.
#[allow(clippy::too_many_lines)]
pub(crate) async fn open(api: &dyn SafeFetchApi, request: GuardedRequest) -> Result<GuardedStream, SafeFetchError> {
    // The send goes through the application's HTTP client: refuse before any vetting or I/O.
    if !package_toolkit_for_rust_laravel::app::is_running() {
        return Err(package_toolkit_for_rust_laravel::app::NoApplication::new("a guarded request").into());
    }
    if let Some(invalid) = request.invalid {
        return Err(SafeFetchError::invalid(invalid));
    }
    // A header the client would refuse fails here, before any lookup (as PSR-7 refuses it in PHP).
    if let Some((name, _)) = request.headers.iter().find(|(name, value)| {
        http::HeaderName::from_bytes(name.trim().as_bytes()).is_err() || http::HeaderValue::from_str(value).is_err()
    }) {
        return Err(SafeFetchError::invalid(format!(
            "The header [{name}] is not a valid header."
        )));
    }
    if request
        .headers
        .iter()
        .any(|(name, _)| name.trim().eq_ignore_ascii_case("host"))
    {
        return Err(SafeFetchError::UnsafeOption {
            option: "headers.Host",
            why: "the Host header is the vetted host, always.",
        });
    }
    let policy = match request.policy {
        Some(policy) => policy,
        None => api.policy()?,
    };

    // The policy's limit is a ceiling: a shorter timeout of the request's own wins.
    let own = request
        .timeout
        .filter(|timeout| !timeout.is_zero())
        .unwrap_or(DEFAULT_TIMEOUT);
    let budget = policy.time_limit().map_or(own, |limit| own.min(limit));
    let deadline = instant_after(Instant::now(), budget);
    let read_timeout = match (
        request.read_timeout.filter(|own| !own.is_zero()),
        policy.read_time_limit(),
    ) {
        (Some(own), Some(limit)) => Some(own.min(limit)),
        (own, limit) => own.or(limit),
    };
    let refuse_to_dial = api.refuses_to_dial();
    let redirects = policy.redirect_policy().clone();

    let (mut method, mut url, mut headers, mut body) = (request.method, request.url, request.headers, request.body);
    let mut jar = request.cookies;
    let mut first_origin: Option<String> = None;
    let mut hops: u8 = 0;

    loop {
        // The lookup is part of the one time budget: a name server that never answers can't
        // hold the request past it.
        let Ok(vetted) = tokio::time::timeout_at(deadline, api.vet_hop(&url, &policy, request.via)).await else {
            let host = url::Url::parse(&url)
                .ok()
                .and_then(|parsed| parsed.host_str().map(str::to_owned))
                .unwrap_or_default();
            return Err(SafeFetchError::unavailable(Reason::Timeout, &url, host));
        };
        let vetted = vetted?;
        let origin = vetted.origin();
        if first_origin.get_or_insert_with(|| origin.clone()) != &origin {
            headers.retain(|(name, _)| {
                let name = name.to_ascii_lowercase();
                CROSS_ORIGIN_HEADERS.contains(&name.as_str()) || redirects.forwarded_headers().contains(&name)
            });
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        // Under a millisecond is spent.
        if remaining < Duration::from_millis(1) {
            return Err(SafeFetchError::unavailable(
                Reason::Timeout,
                vetted.url(),
                vetted.host(),
            ));
        }

        // The jar's cookies for this hop replace a `Cookie` header of the request's own, as
        // Guzzle's `withCookieHeader` does.
        let hop_headers = match jar.as_ref().and_then(|jar| jar.header_for(vetted.url())) {
            Some(cookie) => {
                let mut hop = headers.clone();
                hop.retain(|(name, _)| !name.trim().eq_ignore_ascii_case("cookie"));
                hop.push(("Cookie".to_owned(), cookie));
                hop
            }
            None => headers.clone(),
        };
        let response = send_hop(
            &vetted,
            &method,
            &hop_headers,
            body.as_ref(),
            remaining,
            deadline,
            refuse_to_dial,
        )
        .await?;
        if let Some(jar) = jar.as_mut() {
            jar.extract(vetted.url(), response.headers());
        }
        let status = response.status().as_u16();
        let location = location(response.headers());

        if let Some(location) = location.filter(|_| redirects.follows(status)) {
            // A followed redirect is judged by its status and Location alone: its body is never read.
            drop(response);
            if hops >= redirects.max_redirects() {
                return Err(SafeFetchError::rejected(
                    Reason::TooManyRedirects,
                    vetted.url(),
                    vetted.host(),
                    None,
                ));
            }
            let next = urls::resolve_redirect(vetted.url(), &location)?;
            if vetted.scheme() == "https"
                && next.to_ascii_lowercase().starts_with("http:")
                && !redirects.allows_downgrade()
            {
                return Err(SafeFetchError::rejected(
                    Reason::RedirectDowngrade,
                    vetted.url(),
                    vetted.host(),
                    None,
                ));
            }
            if switches_to_get(status, &method) {
                method = Method::GET;
                body = None;
                headers.retain(|(name, _)| !name.to_ascii_lowercase().starts_with("content-"));
            }
            url = next;
            hops += 1;
            continue;
        }

        let mut response_headers = response.headers().clone();
        response_headers.remove(TRUNCATED_HEADER);
        let cap = if request.streamed { policy.response_cap() } else { None };
        if let Some(cap) = cap
            && data::header(&response_headers, "content-length")
                .and_then(|declared| declared.trim().parse::<u64>().ok())
                .is_some_and(|declared| declared > cap)
        {
            return Err(SafeFetchError::failed(Reason::TooLarge, vetted.url(), vetted.host()));
        }

        return Ok(GuardedStream {
            status: response.status(),
            headers: response_headers,
            vetted,
            chunks: Box::pin(response.chunks()),
            cap,
            received: 0,
            exceeded: false,
            done: false,
            read_timeout: if request.streamed { read_timeout } else { None },
            deadline,
            cookies: jar.map_or_else(Vec::new, |jar| jar.cookies()),
        });
    }
}

/// One hop, on a transport pinned to the vetted destination.
async fn send_hop(
    vetted: &VettedDestination,
    method: &Method,
    headers: &[(String, String)],
    body: Option<&(Bytes, String)>,
    remaining: Duration,
    deadline: Instant,
    refuse_to_dial: bool,
) -> Result<StreamedResponse, SafeFetchError> {
    let pin = vetted.clone();
    let mut pending = Client::new()
        .request(method.clone(), vetted.url())
        .timeout(remaining)
        .configure_transport(move |transport| {
            let transport = pin.pin(transport);
            if refuse_to_dial {
                transport.connector_layer(RefuseToDial)
            } else {
                transport
            }
        });
    for (name, value) in headers {
        pending = pending.header(name, value);
    }
    if let Some((bytes, content_type)) = body {
        pending = pending.body(bytes.clone(), content_type.as_str());
    }

    match tokio::time::timeout_at(deadline, pending.stream()).await {
        Err(_) => Err(SafeFetchError::failed(Reason::Timeout, vetted.url(), vetted.host())),
        Ok(Err(error)) => Err(transport_failure(error, vetted.url(), vetted.host())),
        Ok(Ok(response)) => Ok(response),
    }
}

/// A response's `Location`, trimmed, `None` when blank. Its bytes past ASCII (obs-text, such as a
/// raw UTF-8 path) are percent-encoded, as Guzzle's URI parsing encodes them, so the redirect is
/// followed (and vetted) like the PHP twin's instead of ending the chain.
fn location(headers: &http::HeaderMap) -> Option<String> {
    let raw = headers.get(http::header::LOCATION)?.as_bytes();
    let mut text = String::with_capacity(raw.len());
    for &byte in raw {
        if byte.is_ascii() {
            text.push(char::from(byte));
        } else {
            let _ = write!(text, "%{byte:02X}");
        }
    }
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// 303 for anything but HEAD, and 301/302 for POST, turn into a GET without a body.
fn switches_to_get(status: u16, method: &Method) -> bool {
    (status == 303 && method != Method::HEAD) || ((status == 301 || status == 302) && method == Method::POST)
}

/// A failed transfer as the guard reports it: `timeout`, `tls`, `protocol`, `cannot_pin` or
/// `connection`. A request the client refused before sending (an invalid header, a stray request
/// under a fake) reaches the caller as the client's error.
pub(crate) fn transport_failure(error: client::Error, url: &str, host: &str) -> SafeFetchError {
    let connection = match &error {
        client::Error::Connection(connection) => connection,
        client::Error::Decode(_) => return SafeFetchError::failed(Reason::Protocol, url, host),
        _ => return SafeFetchError::Http(error),
    };
    if connection.is_timeout() {
        return SafeFetchError::failed(Reason::Timeout, url, host);
    }
    let mut source: Option<&(dyn StdError + 'static)> = Some(connection);
    while let Some(cause) = source {
        if cause.is::<DialRefused>() {
            return SafeFetchError::UnfakedRequest;
        }
        if cause.is::<NotPinned>() {
            return SafeFetchError::rejected(Reason::CannotPin, url, host, None);
        }
        if cause.is::<rustls::Error>() {
            return SafeFetchError::failed(Reason::Tls, url, host);
        }
        if cause
            .downcast_ref::<hyper::Error>()
            .is_some_and(|error| error.is_parse() || error.is_parse_status())
        {
            return SafeFetchError::failed(Reason::Protocol, url, host);
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::TimedOut {
                return SafeFetchError::failed(Reason::Timeout, url, host);
            }
            // An io::Error's source() skips the error it wraps (rustls nests one io::Error in another).
            if let Some(inner) = io.get_ref() {
                source = Some(inner);
                continue;
            }
        }
        source = cause.source();
    }
    SafeFetchError::failed(Reason::Connection, url, host)
}

/// The fake's connector layer: every connection fails before a socket opens.
#[derive(Debug, Clone, Copy)]
struct RefuseToDial;

impl<S> tower_layer::Layer<S> for RefuseToDial {
    type Service = Refusing<S>;

    fn layer(&self, _inner: S) -> Self::Service {
        Refusing(PhantomData)
    }
}

/// A connector that never connects.
struct Refusing<S>(PhantomData<fn() -> S>);

impl<S> Clone for Refusing<S> {
    fn clone(&self) -> Self {
        Self(PhantomData)
    }
}

type BoxError = Box<dyn StdError + Send + Sync>;

impl<S, R> tower_service::Service<R> for Refusing<S>
where
    S: tower_service::Service<R>,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = std::future::Ready<Result<S::Response, BoxError>>;

    fn poll_ready(&mut self, _context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: R) -> Self::Future {
        std::future::ready(Err(Box::new(DialRefused)))
    }
}

/// A guarded request tried to reach the network under the fake.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("a guarded request reached the network under SafeFetchFake")]
struct DialRefused;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_switch_as_browsers_switch_them() {
        assert!(switches_to_get(303, &Method::PUT));
        assert!(!switches_to_get(303, &Method::HEAD));
        assert!(switches_to_get(302, &Method::POST));
        assert!(!switches_to_get(302, &Method::PUT));
        assert!(!switches_to_get(307, &Method::POST));
    }

    #[test]
    fn builders_keep_what_they_are_given() {
        let request = GuardedRequest::put("https://a.example/")
            .accept("text/plain")
            .token("t")
            .headers([("X-A", "1")])
            .form([("a", "b c")])
            .read_timeout(Duration::from_secs(1));
        assert_eq!(request.method(), Method::PUT);
        assert_eq!(request.url(), "https://a.example/");
        assert_eq!(request.headers.len(), 3);
        assert_eq!(
            request.body,
            Some((Bytes::from("a=b+c"), "application/x-www-form-urlencoded".to_owned()))
        );
        for request in [
            GuardedRequest::head("h"),
            GuardedRequest::patch("p"),
            GuardedRequest::delete("d"),
        ] {
            assert!(request.body.is_none());
        }
    }
}
