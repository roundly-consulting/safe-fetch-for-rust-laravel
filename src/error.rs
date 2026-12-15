//! The crate's error: why a URL was not fetched.
//!
//! The message is the translated, address-free `safe-fetch::messages.<reason>` line, safe to show
//! the person who sent the URL. The URL itself (which may carry a token) is kept for logs but is
//! never part of `Display` or `Debug`.

use std::fmt;

use package_toolkit_for_rust_laravel::retry_after::RetryAfter;
use package_toolkit_for_rust_laravel::translation;

use crate::{BlockedBy, PolicyError, Reason};

/// A refusal's details.
#[derive(Clone, PartialEq, Eq)]
pub struct Refusal {
    reason: Reason,
    url: String,
    host: String,
    blocked_by: Option<BlockedBy>,
    status: Option<u16>,
    retry_after: Option<u64>,
}

impl Refusal {
    /// Why.
    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// The URL refused. Sensitive: it may carry a token; never show it to anyone but an operator.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The host it named, when that was read (empty otherwise).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Which rule refused a `blocked` destination.
    pub fn blocked_by(&self) -> Option<BlockedBy> {
        self.blocked_by
    }

    /// The status of a `status` failure.
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// How long the server asked to wait (`Retry-After`, at most a day), for a retryable status.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        self.retry_after.map(std::time::Duration::from_secs)
    }

    /// Whether trying again later can help: DNS, a timeout or a broken connection, or a status
    /// of 408, 429 or 5xx.
    pub fn retryable(&self) -> bool {
        match self.status {
            Some(status) => status == 408 || status == 429 || status >= 500,
            None => self.reason.retryable(),
        }
    }

    /// The translated message.
    pub fn message(&self) -> String {
        let key = format!("{}::messages.{}", crate::NAMESPACE, self.reason.as_str());
        let status = self.status.map_or_else(String::new, |status| status.to_string());
        let line = translation::trans_with(&key, &[("status", status.as_str())]);
        if line == key {
            format!("The request was refused ({}).", self.reason)
        } else {
            line
        }
    }
}

impl fmt::Debug for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Refusal")
            .field("reason", &self.reason)
            .field("host", &self.host)
            .field("blocked_by", &self.blocked_by)
            .field("status", &self.status)
            .field("retry_after", &self.retry_after)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message())
    }
}

/// Everything that can go wrong in the crate.
///
/// The three refusals carry a [`Reason`]: [`Rejected`](Self::Rejected) (the guard refused the
/// destination), [`Unavailable`](Self::Unavailable) (it could not be reached: DNS, the time
/// budget) and [`FetchFailed`](Self::FetchFailed) (the transfer failed: a status, a cap, the
/// connection, TLS). The others are programming or environment errors.
#[derive(Debug, thiserror::Error, laravel::errors::Status)]
pub enum SafeFetchError {
    /// The guard refused the destination.
    #[error("{0}")]
    #[status(422)]
    Rejected(Refusal),
    /// The destination could not be reached (DNS, the time budget).
    #[error("{0}")]
    #[status(503)]
    Unavailable(Refusal),
    /// The transfer failed: a status, a cap, the connection, TLS or the protocol.
    #[error("{0}")]
    #[status(502)]
    FetchFailed(Refusal),
    /// A request option that would let the guard be bypassed.
    #[error("A guarded request cannot use the [{option}] option: {why}")]
    #[status(500)]
    UnsafeOption {
        /// The option.
        option: &'static str,
        /// Why it is refused.
        why: &'static str,
    },
    /// A policy or option value the crate can't use.
    #[error(transparent)]
    #[status(500)]
    Policy(#[from] PolicyError),
    /// A guarded request reached the network under [`SafeFetchFake`](crate::SafeFetchFake).
    #[error(
        "A guarded request reached the network under SafeFetchFake; answer it with client::fake(), or call allow_real_requests()."
    )]
    #[status(500)]
    UnfakedRequest,
    /// A download could not be written.
    #[error("{0}")]
    #[status(500)]
    Io(#[from] std::io::Error),
    /// A guarded request was sent outside a running application, whose HTTP client it needs.
    #[error(transparent)]
    #[status(500)]
    NoApplication(#[from] package_toolkit_for_rust_laravel::app::NoApplication),
    /// The HTTP client refused the request before sending it (an invalid header, a stray request
    /// under `client::fake()`).
    #[error(transparent)]
    #[status(500)]
    Http(#[from] laravel::http::client::Error),
}

impl SafeFetchError {
    pub(crate) fn refusal(
        reason: Reason,
        url: &str,
        host: impl Into<String>,
        blocked_by: Option<BlockedBy>,
    ) -> Refusal {
        Refusal {
            reason,
            url: url.to_owned(),
            host: host.into(),
            blocked_by,
            status: None,
            retry_after: None,
        }
    }

    pub(crate) fn rejected(reason: Reason, url: &str, host: impl Into<String>, blocked_by: Option<BlockedBy>) -> Self {
        Self::Rejected(Self::refusal(reason, url, host, blocked_by))
    }

    pub(crate) fn unavailable(reason: Reason, url: &str, host: impl Into<String>) -> Self {
        Self::Unavailable(Self::refusal(reason, url, host, None))
    }

    pub(crate) fn failed(reason: Reason, url: &str, host: impl Into<String>) -> Self {
        Self::FetchFailed(Self::refusal(reason, url, host, None))
    }

    pub(crate) fn for_status(url: &str, host: impl Into<String>, status: u16, retry_after: Option<u64>) -> Self {
        let mut refusal = Self::refusal(Reason::Status, url, host, None);
        refusal.status = Some(status);
        refusal.retry_after = retry_after;
        Self::FetchFailed(refusal)
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::Policy(PolicyError::new(message))
    }

    /// The refusal, for the three refusal variants.
    pub fn refused(&self) -> Option<&Refusal> {
        match self {
            Self::Rejected(refusal) | Self::Unavailable(refusal) | Self::FetchFailed(refusal) => Some(refusal),
            _ => None,
        }
    }

    /// Why the URL was not fetched, for the refusals.
    pub fn reason(&self) -> Option<Reason> {
        self.refused().map(Refusal::reason)
    }

    /// Which rule refused a `blocked` destination.
    pub fn blocked_by(&self) -> Option<BlockedBy> {
        self.refused().and_then(Refusal::blocked_by)
    }

    /// The host the refused URL named (empty when it was never read).
    pub fn host(&self) -> &str {
        self.refused().map_or("", Refusal::host)
    }

    /// The refused URL. Sensitive: never show it to anyone but an operator.
    pub fn url(&self) -> &str {
        self.refused().map_or("", Refusal::url)
    }

    /// The status of a `status` failure.
    pub fn status(&self) -> Option<u16> {
        self.refused().and_then(Refusal::status)
    }

    /// Whether trying again later can help.
    pub fn retryable(&self) -> bool {
        self.refused().is_some_and(Refusal::retryable)
    }

    /// How long the server asked to wait (`Retry-After`, at most a day), for a retryable status.
    /// The same value the toolkit's [`RetryAfter`] trait reports, without importing it.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        self.refused().and_then(Refusal::retry_after)
    }
}

impl RetryAfter for SafeFetchError {
    fn retry_after(&self) -> Option<std::time::Duration> {
        Self::retry_after(self)
    }
}
