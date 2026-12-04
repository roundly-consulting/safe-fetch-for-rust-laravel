use laravel::config::Section;
use laravel::context::Context;
use package_toolkit_for_rust_laravel::config::{ConfigError, Ranged};

use crate::urls::{self, CanonicalUrl};
use crate::{DestinationPolicy, PolicyError, RedirectPolicy};

/// The `safe-fetch` settings, read from the same environment variables as the PHP twin. Blank
/// (`KEY=`) means not set; booleans read `true/false`, `1/0`, `on/off`, `yes/no`.
///
/// The lists (ports, hosts, ranges, app hosts, redirect statuses and forwarded headers) are
/// code-only, as in PHP: change them with `config.section_mut::<SafeFetchConfig>()` in
/// `with_config`. Every value is checked when the application boots.
// One bool per PHP setting: the twin's keys, not a state machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Section)]
pub struct SafeFetchConfig {
    /// Allow http as well as https (`SAFE_FETCH_ALLOW_HTTP`).
    #[env("SAFE_FETCH_ALLOW_HTTP", default = false)]
    pub allow_http: bool,

    /// Only these ports; `None` allows any.
    pub ports: Option<Vec<u16>>,

    /// A strict host allowlist (`name` or `*.name`); empty: none.
    pub allowed_hosts: Vec<String>,

    /// Hosts refused as well.
    pub blocked_hosts: Vec<String>,

    /// Hosts trusted to resolve to private addresses (cloud metadata stays refused).
    pub private_hosts: Vec<String>,

    /// Addresses or ranges let through although private.
    pub allowed_ranges: Vec<String>,

    /// Addresses or ranges refused as well.
    pub blocked_ranges: Vec<String>,

    /// Refuse the app's own host (`APP_URL`) and `extra_app_hosts`.
    #[section(default = true)]
    pub block_app_hosts: bool,

    /// More hosts of the app's own.
    pub extra_app_hosts: Vec<String>,

    /// Follow redirects, re-vetting every hop (`SAFE_FETCH_REDIRECTS`).
    #[env("SAFE_FETCH_REDIRECTS", default = false)]
    pub redirects: bool,

    /// The most redirects followed (`SAFE_FETCH_MAX_REDIRECTS`, 0–10).
    #[env("SAFE_FETCH_MAX_REDIRECTS", default = "3")]
    pub max_redirects: Ranged<0, 10>,

    /// The redirect statuses followed; `None`: 307 and 308 (all five for `fetch`/`download`).
    pub redirect_statuses: Option<Vec<u16>>,

    /// Follow a redirect from https to http.
    pub allow_downgrade: bool,

    /// Headers also sent on to another origin after a redirect.
    pub forward_headers: Vec<String>,

    /// The response cap of a guarded request (`SAFE_FETCH_REQUEST_MAX_BYTES`); unset: none.
    #[env("SAFE_FETCH_REQUEST_MAX_BYTES")]
    pub request_max_bytes: Option<Ranged<1, { i64::MAX }>>,

    /// The time limit of a guarded request, seconds (`SAFE_FETCH_REQUEST_TIMEOUT`, 1–600).
    #[env("SAFE_FETCH_REQUEST_TIMEOUT")]
    pub request_timeout: Option<Ranged<1, 600>>,

    /// The idle limit of a guarded stream, seconds (`SAFE_FETCH_REQUEST_READ_TIMEOUT`, 1–600).
    #[env("SAFE_FETCH_REQUEST_READ_TIMEOUT")]
    pub request_read_timeout: Option<Ranged<1, 600>>,

    /// The byte cap of `fetch` and `download` (`SAFE_FETCH_MAX_BYTES`).
    #[env("SAFE_FETCH_MAX_BYTES", default = "5242880")]
    pub fetch_max_bytes: Ranged<1, { i64::MAX }>,

    /// The time limit of `fetch` and `download`, seconds (`SAFE_FETCH_TIMEOUT`, 1–600).
    #[env("SAFE_FETCH_TIMEOUT", default = "30")]
    pub fetch_timeout: Ranged<1, 600>,
}

impl SafeFetchConfig {
    /// The running application's settings; the defaults outside one.
    pub fn current() -> Self {
        Context::current()
            .and_then(|_| laravel::config().get::<Self>().cloned())
            .unwrap_or_default()
    }

    /// The configured policy, `app_url` naming the app's own host (`APP_URL`).
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] naming the setting that holds a value the guard can't use.
    pub fn policy(&self, app_url: &str) -> Result<DestinationPolicy, ConfigError> {
        let mut policy = DestinationPolicy::new().block_app_hosts(self.block_app_hosts);
        if self.allow_http {
            policy = policy.allow_http();
        }
        policy = setting("safe-fetch.ports", &self.ports, policy.ports(self.ports.clone()))?;
        if !self.allowed_hosts.is_empty() {
            policy = setting(
                "safe-fetch.hosts.allowed",
                &self.allowed_hosts,
                policy.allow_hosts(&self.allowed_hosts),
            )?;
        }
        policy = setting(
            "safe-fetch.hosts.blocked",
            &self.blocked_hosts,
            policy.block_hosts(&self.blocked_hosts),
        )?;
        policy = setting(
            "safe-fetch.hosts.private",
            &self.private_hosts,
            policy.trust_private_hosts(&self.private_hosts),
        )?;
        policy = setting(
            "safe-fetch.ranges.allowed",
            &self.allowed_ranges,
            policy.allow_ranges(&self.allowed_ranges),
        )?;
        policy = setting(
            "safe-fetch.ranges.blocked",
            &self.blocked_ranges,
            policy.block_ranges(&self.blocked_ranges),
        )?;
        policy = setting(
            "safe-fetch.app_hosts.extra",
            &self.extra_app_hosts,
            policy.app_hosts(&self.extra_app_hosts),
        )?;
        if let Some(app) = app_url_of(app_url) {
            let own = [app.host()];
            policy = setting(
                "app.url",
                &app_url,
                if app.is_ip_literal() {
                    policy.app_addresses(own)
                } else {
                    policy.app_hosts(own)
                },
            )?;
        }
        policy = policy.redirects(self.redirect_policy()?);
        let bytes = self.request_max_bytes.map(|bytes| positive(bytes.get()));
        policy = setting("safe-fetch.request.max_bytes", &bytes, policy.max_response_bytes(bytes))?;
        let timeout = self.request_timeout.map(|seconds| seconds_of(seconds.get()));
        policy = setting("safe-fetch.request.timeout", &timeout, policy.timeout(timeout))?;
        let read = self.request_read_timeout.map(|seconds| seconds_of(seconds.get()));
        setting("safe-fetch.request.read_timeout", &read, policy.read_timeout(read))
    }

    /// The configured redirect policy.
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] for a status outside 301, 302, 303, 307 and 308, or a header name that
    /// is none.
    pub fn redirect_policy(&self) -> Result<RedirectPolicy, ConfigError> {
        let max = u8::try_from(self.max_redirects.get()).unwrap_or(3);
        let mut redirects = setting(
            "safe-fetch.redirects.max",
            &max,
            RedirectPolicy::none().enabled(self.redirects, Some(max)),
        )?
        .allowing_downgrade(self.allow_downgrade);
        if let Some(statuses) = &self.redirect_statuses {
            redirects = setting(
                "safe-fetch.redirects.statuses",
                statuses,
                redirects.with_statuses(statuses.iter().copied()),
            )?;
        }
        setting(
            "safe-fetch.redirects.forward_headers",
            &self.forward_headers,
            redirects.forward_headers(&self.forward_headers),
        )
    }

    /// Whether `APP_URL` is set but names no host the guard can read (so the app's own host is
    /// not refused).
    pub fn app_url_unreadable(app_url: &str) -> bool {
        !app_url.trim().is_empty() && app_url_of(app_url).is_none()
    }
}

/// A setting's value, or a [`ConfigError`] naming it.
fn setting<T>(key: &str, value: &impl std::fmt::Debug, result: Result<T, PolicyError>) -> Result<T, ConfigError> {
    result.map_err(|error| ConfigError::invalid(key, format!("{value:?}"), error.to_string()))
}

fn positive(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(1)
}

fn seconds_of(value: i64) -> std::time::Duration {
    std::time::Duration::from_secs(positive(value))
}

/// `APP_URL` canonicalised; a value without a scheme is read as https.
fn app_url_of(url: &str) -> Option<CanonicalUrl> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let has_scheme = url.find("://").is_some_and(|at| {
        let scheme = &url[..at];
        scheme.bytes().next().is_some_and(|first| first.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-'))
    });
    let url = if has_scheme {
        url.to_owned()
    } else {
        format!("https://{}", url.trim_start_matches('/'))
    };
    urls::canonical(&url).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_url_is_read_like_php_reads_it() {
        assert_eq!(
            app_url_of("app.example/x").map(|url| url.host().to_owned()),
            Some("app.example".to_owned())
        );
        assert_eq!(
            app_url_of("http://10.0.0.1:8080").map(|url| url.host().to_owned()),
            Some("10.0.0.1".to_owned())
        );
        assert!(app_url_of("  ").is_none());
        assert!(SafeFetchConfig::app_url_unreadable("http://a b/"));
        assert!(!SafeFetchConfig::app_url_unreadable(""));
    }
}
