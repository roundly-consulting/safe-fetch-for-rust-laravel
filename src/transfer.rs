//! `fetch` and `download`'s shared transfer: a guarded GET with caps of its own (PHP
//! `CappedTransfer`).

use std::time::{Duration, SystemTime};

use crate::data::{self, FetchOptions};
use crate::request::{self, GuardedRequest, GuardedStream};
use crate::urls::REDIRECT_STATUSES;
use crate::{Reason, SafeFetchApi, SafeFetchConfig, SafeFetchError, Via};

/// The longest `Retry-After` honoured: a day.
const MAX_RETRY_AFTER: u64 = 86_400;

/// A 2xx answer whose body is still to read, capped at `max_bytes` (past it: `too_large`).
pub(crate) async fn run(
    api: &dyn SafeFetchApi,
    url: &str,
    options: FetchOptions,
    via: Via,
) -> Result<GuardedStream, SafeFetchError> {
    let config = SafeFetchConfig::current();
    let max_bytes = options
        .max_bytes
        .unwrap_or_else(|| u64::try_from(config.fetch_max_bytes.get()).unwrap_or(1));
    let timeout = options
        .timeout
        .unwrap_or_else(|| Duration::from_secs(u64::try_from(config.fetch_timeout.get()).unwrap_or(30)));
    if max_bytes < 1 {
        return Err(SafeFetchError::invalid(format!(
            "A fetch byte cap must be at least 1, [{max_bytes}] given."
        )));
    }
    if timeout < Duration::from_secs(1) || timeout > Duration::from_secs(600) {
        return Err(SafeFetchError::invalid(format!(
            "A fetch timeout must be between 1 and 600 seconds, [{}] given.",
            timeout.as_secs()
        )));
    }

    let policy = match options.policy {
        Some(policy) => policy,
        None => api.policy()?,
    };
    let mut redirects = policy.redirect_policy().clone();
    if let Some(follow) = options.follow_redirects {
        redirects = redirects.enabled(follow, None)?;
    }
    // Only GETs here, so every redirect status keeps the method: all five, unless the policy names some.
    if redirects.is_enabled() && !redirects.statuses_given() {
        redirects = redirects.with_statuses(REDIRECT_STATUSES)?;
    }
    // fetch() and download() have caps of their own: the policy's request caps do not apply.
    let policy = policy.redirects(redirects).max_response_bytes(None)?.timeout(None)?;

    let mut request = GuardedRequest::get(url)
        .policy(policy)
        .headers(options.headers)
        .timeout(timeout)
        .via(via);
    if let Some(accept) = options.accept {
        request = request.accept(accept);
    }

    let answer = request::open(api, request).await?;
    let host = answer.destination().host().to_owned();
    if !answer.successful() {
        let status = answer.status().as_u16();
        let retryable = status == 408 || status == 429 || status >= 500;
        let wait = if retryable {
            answer.header("retry-after").and_then(retry_after)
        } else {
            None
        };
        return Err(SafeFetchError::for_status(url, host, status, wait));
    }
    if data::header(answer.headers(), "content-length")
        .and_then(|declared| declared.trim().parse::<u64>().ok())
        .is_some_and(|declared| declared > max_bytes)
    {
        return Err(SafeFetchError::failed(Reason::TooLarge, url, host));
    }
    Ok(answer.capped(Some(max_bytes)))
}

/// `Retry-After` in seconds (a number or an HTTP date), at most a day.
pub(crate) fn retry_after(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(
            value
                .parse::<u64>()
                .map_or(MAX_RETRY_AFTER, |seconds| seconds.min(MAX_RETRY_AFTER)),
        );
    }
    let at = httpdate::parse_http_date(value).ok()?;
    let wait = at.duration_since(SystemTime::now()).map_or(0, |wait| wait.as_secs());
    Some(wait.min(MAX_RETRY_AFTER))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_is_read_in_seconds_or_as_a_date() {
        assert_eq!(retry_after(" 120 "), Some(120));
        assert_eq!(retry_after("999999999999999999999"), Some(MAX_RETRY_AFTER));
        assert_eq!(retry_after("90000"), Some(MAX_RETRY_AFTER));
        assert_eq!(retry_after(""), None);
        assert_eq!(retry_after("soon"), None);
        assert_eq!(retry_after("Sun, 06 Nov 1994 08:49:37 GMT"), Some(0));
        let later = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(600));
        assert!(retry_after(&later).is_some_and(|wait| (590..=600).contains(&wait)));
    }
}
