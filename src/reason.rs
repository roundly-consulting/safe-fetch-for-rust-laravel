//! Why a URL was not fetched, which rule refused it, and where it was judged.

use std::fmt;

use enums_for_rust_laravel::Helpers;
use serde::{Deserialize, Serialize};

/// Why a URL was not fetched. The first seven are the vetting verdicts the contract fixture pins;
/// the rest come from the policy, from sending and from `fetch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Helpers)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Not a URL the guard can parse one way only (a control character, no authority, a `\`).
    InvalidUrl,
    /// Not http(s), or a scheme the policy does not allow (https only by default).
    Scheme,
    /// User info (`user:pw@`) in the authority.
    Credentials,
    /// A host spelled in a form parsers disagree on (numeric IPv4, `%`, a zone id, whitespace).
    NonCanonicalHost,
    /// A port outside 1–65535, or one the policy does not allow.
    Port,
    /// A private, loopback, metadata or blocked destination; see `blocked_by()` on the error.
    Blocked,
    /// The host name does not resolve. DNS can heal, so it is retryable.
    Unresolved,
    /// The policy has a strict host allowlist and the host is not on it.
    NotAllowed,
    /// The connection could not be pinned to the vetted addresses.
    CannotPin,
    /// More redirects than the policy allows.
    TooManyRedirects,
    /// A redirect from https to http.
    RedirectDowngrade,
    /// The time budget ran out.
    Timeout,
    /// `fetch` got a non-2xx answer; retryable for 408, 429 and 5xx.
    Status,
    /// The body is larger than the byte cap.
    TooLarge,
    /// The connection failed or broke off.
    Connection,
    /// The server's TLS certificate could not be verified.
    Tls,
    /// The answer was not readable HTTP.
    Protocol,
}

impl Reason {
    /// Every reason, in the PHP twin's order.
    pub const ALL: [Self; 17] = [
        Self::InvalidUrl,
        Self::Scheme,
        Self::Credentials,
        Self::NonCanonicalHost,
        Self::Port,
        Self::Blocked,
        Self::Unresolved,
        Self::NotAllowed,
        Self::CannotPin,
        Self::TooManyRedirects,
        Self::RedirectDowngrade,
        Self::Timeout,
        Self::Status,
        Self::TooLarge,
        Self::Connection,
        Self::Tls,
        Self::Protocol,
    ];

    /// The PHP backing value (`invalid_url`, `blocked`, …), also the translation key.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidUrl => "invalid_url",
            Self::Scheme => "scheme",
            Self::Credentials => "credentials",
            Self::NonCanonicalHost => "non_canonical_host",
            Self::Port => "port",
            Self::Blocked => "blocked",
            Self::Unresolved => "unresolved",
            Self::NotAllowed => "not_allowed",
            Self::CannotPin => "cannot_pin",
            Self::TooManyRedirects => "too_many_redirects",
            Self::RedirectDowngrade => "redirect_downgrade",
            Self::Timeout => "timeout",
            Self::Status => "status",
            Self::TooLarge => "too_large",
            Self::Connection => "connection",
            Self::Tls => "tls",
            Self::Protocol => "protocol",
        }
    }

    /// Whether trying again later can help. For `status` the error decides (408, 429 and 5xx can
    /// heal, a 404 cannot), so this returns false for it.
    pub fn retryable(self) -> bool {
        matches!(self, Self::Unresolved | Self::Timeout | Self::Connection)
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Which rule refused a `blocked` destination. For logs and operators only: never show it to the
/// person who sent the URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Helpers)]
#[serde(rename_all = "snake_case")]
pub enum BlockedBy {
    /// `localhost` / `*.localhost`.
    Hostname,
    /// A host on the policy's blocked list.
    BlockedHost,
    /// One of the app's own hosts or addresses.
    AppHost,
    /// An address in one of the policy's blocked ranges.
    BlockedRange,
    /// A private address no allowed range or private host exempts.
    PrivateAddress,
}

impl BlockedBy {
    /// The PHP value (`hostname`, `blocked_host`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hostname => "hostname",
            Self::BlockedHost => "blocked_host",
            Self::AppHost => "app_host",
            Self::BlockedRange => "blocked_range",
            Self::PrivateAddress => "private_address",
        }
    }
}

impl fmt::Display for BlockedBy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Where a URL was judged, so alerting can tell an attempt on the network apart from a form that
/// refused what someone typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Helpers)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// `vet()`.
    Vet,
    /// `allows()`, and the `SafeUrl` rule.
    Allows,
    /// `precheck()`, and `SafeUrl::without_lookup()`.
    Precheck,
    /// A hop of a guarded request.
    Request,
    /// A hop of `fetch()`.
    Fetch,
    /// A hop of `download()`.
    Download,
}

impl Via {
    /// The PHP value (`vet`, `allows`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vet => "vet",
            Self::Allows => "allows",
            Self::Precheck => "precheck",
            Self::Request => "request",
            Self::Fetch => "fetch",
            Self::Download => "download",
        }
    }
}

impl fmt::Display for Via {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}
