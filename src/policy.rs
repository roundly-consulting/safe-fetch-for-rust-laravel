//! What the guard lets through: schemes, ports, host lists, address ranges, the app's own hosts,
//! redirects and response caps.
//!
//! Private, loopback, link-local (cloud metadata), carrier-grade NAT, multicast, documentation
//! and reserved addresses are always refused; a policy only adds to or carves out of that.
//!
//! ```
//! use safe_fetch_for_rust_laravel::DestinationPolicy;
//!
//! let policy = DestinationPolicy::default()
//!     .allow_http()
//!     .allow_hosts(["api.example.com", "*.cdn.example.com"])?
//!     .follow_redirects(2)?;
//!
//! assert_eq!(policy.allowed_schemes(), ["http", "https"]);
//! assert!(policy.redirect_policy().is_enabled());
//! # Ok::<(), safe_fetch_for_rust_laravel::PolicyError>(())
//! ```

use std::time::Duration;

use crate::urls::REDIRECT_STATUSES;
use crate::{host_pattern, ranges};

/// A policy that can't be built: the message names the value and what it must be.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct PolicyError {
    message: String,
}

impl PolicyError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Which redirects a guarded request follows. Every hop is vetted like the first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectPolicy {
    enabled: bool,
    max: u8,
    statuses: Vec<u16>,
    statuses_given: bool,
    allow_downgrade: bool,
    forward_headers: Vec<String>,
}

impl Default for RedirectPolicy {
    fn default() -> Self {
        Self::none()
    }
}

impl RedirectPolicy {
    /// No redirects followed: a redirect is the answer.
    pub fn none() -> Self {
        Self {
            enabled: false,
            max: 3,
            statuses: vec![307, 308],
            statuses_given: false,
            allow_downgrade: false,
            forward_headers: Vec::new(),
        }
    }

    /// Up to `max` (0–10) redirects that keep the method and body (307, 308), forwarding
    /// `forward_headers` across origins too.
    ///
    /// # Errors
    ///
    /// For a limit above 10 or a value that is no header name.
    pub fn method_preserving<I, S>(max: u8, forward_headers: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self::none().enabled(true, Some(max))?.forward_headers(forward_headers)
    }

    /// Redirects on or off; `max` replaces the limit (0–10).
    ///
    /// # Errors
    ///
    /// For a limit above 10.
    pub fn enabled(mut self, enabled: bool, max: Option<u8>) -> Result<Self, PolicyError> {
        self.enabled = enabled;
        match max {
            Some(max) => self.max(max),
            None => Ok(self),
        }
    }

    /// The statuses followed (any of 301, 302, 303, 307, 308; 307 and 308 by default).
    ///
    /// # Errors
    ///
    /// For an empty list, or a status outside the five.
    pub fn with_statuses(mut self, statuses: impl IntoIterator<Item = u16>) -> Result<Self, PolicyError> {
        let mut followed: Vec<u16> = Vec::new();
        for status in statuses {
            if !REDIRECT_STATUSES.contains(&status) {
                return Err(PolicyError::new(format!(
                    "A followed redirect status must be one of 301, 302, 303, 307 or 308, [{status}] given."
                )));
            }
            followed.push(status);
        }
        if followed.is_empty() {
            return Err(PolicyError::new(
                "Follow at least one redirect status, or turn redirects off.",
            ));
        }
        followed.sort_unstable();
        followed.dedup();
        self.statuses = followed;
        self.statuses_given = true;
        Ok(self)
    }

    /// Headers sent on to another origin as well (credentials are dropped there otherwise).
    ///
    /// # Errors
    ///
    /// For a value that is no header name.
    pub fn forward_headers<I, S>(mut self, headers: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut names: Vec<String> = Vec::new();
        for header in headers {
            let header = header.as_ref();
            if !is_token(header) {
                return Err(PolicyError::new(format!("[{header}] is not a header name.")));
            }
            let name = header.to_ascii_lowercase();
            if !names.contains(&name) {
                names.push(name);
            }
        }
        self.forward_headers = names;
        Ok(self)
    }

    /// Whether a redirect from https to http is followed (refused by default).
    #[must_use]
    pub fn allowing_downgrade(mut self, allow: bool) -> Self {
        self.allow_downgrade = allow;
        self
    }

    /// The most redirects followed (0–10).
    ///
    /// # Errors
    ///
    /// For a limit above 10.
    pub fn max(mut self, max: u8) -> Result<Self, PolicyError> {
        if max > 10 {
            return Err(PolicyError::new(format!(
                "A redirect limit must be between 0 and 10, [{max}] given."
            )));
        }
        self.max = max;
        Ok(self)
    }

    /// Whether a redirect with `status` is followed.
    pub fn follows(&self, status: u16) -> bool {
        self.enabled && self.statuses.contains(&status)
    }

    /// Whether redirects are followed at all.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The most redirects followed.
    pub fn max_redirects(&self) -> u8 {
        self.max
    }

    /// The statuses followed, sorted.
    pub fn statuses(&self) -> &[u16] {
        &self.statuses
    }

    /// Whether the statuses were chosen, rather than the 307/308 default.
    pub fn statuses_given(&self) -> bool {
        self.statuses_given
    }

    /// Whether an https → http redirect is followed.
    pub fn allows_downgrade(&self) -> bool {
        self.allow_downgrade
    }

    /// The headers also sent to another origin, lowercase.
    pub fn forwarded_headers(&self) -> &[String] {
        &self.forward_headers
    }
}

/// An HTTP token (RFC 9110): what a header name may be.
pub(crate) fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&byte))
}

/// The destinations a guarded URL may reach.
///
/// The default policy allows https only, any port, no host lists, the app's own hosts refused, no
/// redirects. The configured one ([`SafeFetchApi::policy`](crate::SafeFetchApi::policy)) is read
/// from the `safe-fetch` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationPolicy {
    schemes: Vec<String>,
    ports: Option<Vec<u16>>,
    allowed_hosts: Vec<String>,
    blocked_hosts: Vec<String>,
    private_hosts: Vec<String>,
    allowed_ranges: Vec<String>,
    blocked_ranges: Vec<String>,
    block_app_hosts: bool,
    app_hosts: Vec<String>,
    app_addresses: Vec<String>,
    redirects: RedirectPolicy,
    max_response_bytes: Option<u64>,
    timeout: Option<Duration>,
    read_timeout: Option<Duration>,
}

impl Default for DestinationPolicy {
    fn default() -> Self {
        Self {
            schemes: vec!["https".to_owned()],
            ports: None,
            allowed_hosts: Vec::new(),
            blocked_hosts: Vec::new(),
            private_hosts: Vec::new(),
            allowed_ranges: Vec::new(),
            blocked_ranges: Vec::new(),
            block_app_hosts: true,
            app_hosts: Vec::new(),
            app_addresses: Vec::new(),
            redirects: RedirectPolicy::none(),
            max_response_bytes: None,
            timeout: None,
            read_timeout: None,
        }
    }
}

impl DestinationPolicy {
    /// The default policy: https only, the app's own hosts refused, no redirects.
    pub fn new() -> Self {
        Self::default()
    }

    /// The schemes allowed: any of `http` and `https`.
    ///
    /// # Errors
    ///
    /// For another scheme, or none.
    pub fn schemes<I, S>(mut self, schemes: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed: Vec<String> = Vec::new();
        for scheme in schemes {
            let scheme = scheme.as_ref();
            if scheme != "http" && scheme != "https" {
                return Err(PolicyError::new(format!(
                    "A scheme must be http or https, [{scheme}] given."
                )));
            }
            allowed.push(scheme.to_owned());
        }
        if allowed.is_empty() {
            return Err(PolicyError::new("Allow at least one scheme."));
        }
        allowed.sort();
        allowed.dedup();
        self.schemes = allowed;
        Ok(self)
    }

    /// Allow http as well as https.
    #[must_use]
    pub fn allow_http(mut self) -> Self {
        self.schemes = vec!["http".to_owned(), "https".to_owned()];
        self
    }

    /// Allow https only.
    #[must_use]
    pub fn https_only(mut self) -> Self {
        self.schemes = vec!["https".to_owned()];
        self
    }

    /// Only these ports (1–65535); `None` allows any.
    ///
    /// # Errors
    ///
    /// For port 0, or an empty list.
    pub fn ports(mut self, ports: Option<impl IntoIterator<Item = u16>>) -> Result<Self, PolicyError> {
        self.ports = match ports {
            None => None,
            Some(ports) => {
                let mut allowed: Vec<u16> = Vec::new();
                for port in ports {
                    if port == 0 {
                        return Err(PolicyError::new(
                            "A port must be an integer between 1 and 65535, [0] given.",
                        ));
                    }
                    allowed.push(port);
                }
                if allowed.is_empty() {
                    return Err(PolicyError::new("Allow at least one port, or pass None for any port."));
                }
                allowed.sort_unstable();
                allowed.dedup();
                Some(allowed)
            }
        };
        Ok(self)
    }

    /// A strict allowlist: only these hosts (`name` or `*.name`). An address is never on it.
    ///
    /// # Errors
    ///
    /// For an empty list (it would allow every host), or an entry that is no host name.
    pub fn allow_hosts<I, S>(mut self, hosts: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let hosts = valid_hosts(hosts)?;
        if hosts.is_empty() {
            return Err(PolicyError::new(
                "An empty allowlist would allow every host; call without_host_allowlist() to lift it.",
            ));
        }
        self.allowed_hosts = hosts;
        Ok(self)
    }

    /// Lift the host allowlist.
    #[must_use]
    pub fn without_host_allowlist(mut self) -> Self {
        self.allowed_hosts.clear();
        self
    }

    /// Refuse these hosts as well (`name` or `*.name`).
    ///
    /// # Errors
    ///
    /// For an entry that is no host name.
    pub fn block_hosts<I, S>(mut self, hosts: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.blocked_hosts = merged(&self.blocked_hosts, valid_hosts(hosts)?);
        Ok(self)
    }

    /// Hosts trusted to resolve to private addresses (an internal service). Cloud-metadata
    /// addresses stay refused for them; only an allowed range opens those.
    ///
    /// # Errors
    ///
    /// For an entry that is no host name.
    pub fn trust_private_hosts<I, S>(mut self, hosts: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.private_hosts = merged(&self.private_hosts, valid_hosts(hosts)?);
        Ok(self)
    }

    /// Trust no host with private addresses.
    #[must_use]
    pub fn without_private_hosts(mut self) -> Self {
        self.private_hosts.clear();
        self
    }

    /// Addresses or `address/prefix` ranges let through although they are private.
    ///
    /// # Errors
    ///
    /// For an entry that is no address or range, or one that covers every address (that is
    /// switching the guard off: don't guard the request instead).
    pub fn allow_ranges<I, S>(mut self, ranges: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.allowed_ranges = merged(&self.allowed_ranges, valid_ranges(ranges, true)?);
        Ok(self)
    }

    /// Drop the allowed ranges.
    #[must_use]
    pub fn without_allowed_ranges(mut self) -> Self {
        self.allowed_ranges.clear();
        self
    }

    /// Refuse these addresses or ranges as well.
    ///
    /// # Errors
    ///
    /// For an entry that is no address or range.
    pub fn block_ranges<I, S>(mut self, ranges: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.blocked_ranges = merged(&self.blocked_ranges, valid_ranges(ranges, false)?);
        Ok(self)
    }

    /// The app's own hosts, refused while [`block_app_hosts`](Self::block_app_hosts) is on.
    ///
    /// # Errors
    ///
    /// For an entry that is no host name.
    pub fn app_hosts<I, S>(mut self, hosts: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.app_hosts = merged(&self.app_hosts, valid_hosts(hosts)?);
        Ok(self)
    }

    /// The app's own addresses (an `APP_URL` that is an address), refused like its hosts.
    ///
    /// # Errors
    ///
    /// For an entry that is no address.
    pub fn app_addresses<I, S>(mut self, addresses: I) -> Result<Self, PolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut valid = self.app_addresses.clone();
        for address in addresses {
            let address = address.as_ref();
            let Some(parsed) = ranges::parse(address.trim()) else {
                return Err(PolicyError::new(format!("[{address}] is not an address.")));
            };
            let written = parsed.to_string();
            if !valid.contains(&written) {
                valid.push(written);
            }
        }
        self.app_addresses = valid;
        Ok(self)
    }

    /// Refuse the app's own hosts and addresses, or not.
    #[must_use]
    pub fn block_app_hosts(mut self, block: bool) -> Self {
        self.block_app_hosts = block;
        self
    }

    /// Let the app's own hosts through.
    #[must_use]
    pub fn without_app_host_block(self) -> Self {
        self.block_app_hosts(false)
    }

    /// The redirect policy.
    #[must_use]
    pub fn redirects(mut self, redirects: RedirectPolicy) -> Self {
        self.redirects = redirects;
        self
    }

    /// Follow up to `max` (0–10) redirects, with the redirect policy's statuses.
    ///
    /// # Errors
    ///
    /// For a limit above 10.
    pub fn follow_redirects(mut self, max: u8) -> Result<Self, PolicyError> {
        self.redirects = self.redirects.enabled(true, Some(max))?;
        Ok(self)
    }

    /// The most a guarded request's response body may hold; a longer body is cut there and
    /// marked truncated (a stream fails `too_large`). `None`: no cap.
    ///
    /// # Errors
    ///
    /// For a cap of 0.
    pub fn max_response_bytes(mut self, bytes: Option<u64>) -> Result<Self, PolicyError> {
        if bytes == Some(0) {
            return Err(PolicyError::new("A response cap must be at least 1 byte, [0] given."));
        }
        self.max_response_bytes = bytes;
        Ok(self)
    }

    /// The longest a guarded request may take, redirects included; a shorter timeout of the
    /// request's own wins. `None`: the request's own.
    ///
    /// # Errors
    ///
    /// For a limit under a second.
    pub fn timeout(mut self, limit: Option<Duration>) -> Result<Self, PolicyError> {
        if let Some(limit) = limit.filter(|limit| *limit < Duration::from_secs(1)) {
            return Err(PolicyError::new(format!(
                "A time limit must be at least 1 second, [{}] given.",
                limit.as_secs()
            )));
        }
        self.timeout = limit;
        Ok(self)
    }

    /// The longest a stream may wait for more of its body; a shorter one of the request's own
    /// wins.
    ///
    /// # Errors
    ///
    /// For a limit under a second.
    pub fn read_timeout(mut self, limit: Option<Duration>) -> Result<Self, PolicyError> {
        if let Some(limit) = limit.filter(|limit| *limit < Duration::from_secs(1)) {
            return Err(PolicyError::new(format!(
                "A read timeout must be at least 1 second, [{}] given.",
                limit.as_secs()
            )));
        }
        self.read_timeout = limit;
        Ok(self)
    }

    /// The allowed schemes, sorted.
    pub fn allowed_schemes(&self) -> &[String] {
        &self.schemes
    }

    /// The allowed ports; `None` allows any.
    pub fn allowed_ports(&self) -> Option<&[u16]> {
        self.ports.as_deref()
    }

    /// The host allowlist (empty: no allowlist).
    pub fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }

    /// The refused hosts.
    pub fn blocked_hosts(&self) -> &[String] {
        &self.blocked_hosts
    }

    /// The hosts trusted with private addresses.
    pub fn private_hosts(&self) -> &[String] {
        &self.private_hosts
    }

    /// The ranges let through.
    pub fn allowed_ranges(&self) -> &[String] {
        &self.allowed_ranges
    }

    /// The ranges refused as well.
    pub fn blocked_ranges(&self) -> &[String] {
        &self.blocked_ranges
    }

    /// Whether the app's own hosts and addresses are refused.
    pub fn blocks_app_hosts(&self) -> bool {
        self.block_app_hosts
    }

    /// The app's own hosts.
    pub fn app_host_names(&self) -> &[String] {
        &self.app_hosts
    }

    /// The app's own addresses.
    pub fn app_address_list(&self) -> &[String] {
        &self.app_addresses
    }

    /// The redirect policy.
    pub fn redirect_policy(&self) -> &RedirectPolicy {
        &self.redirects
    }

    /// The response cap of a guarded request.
    pub fn response_cap(&self) -> Option<u64> {
        self.max_response_bytes
    }

    /// The time limit of a guarded request.
    pub fn time_limit(&self) -> Option<Duration> {
        self.timeout
    }

    /// The read timeout of a guarded stream.
    pub fn read_time_limit(&self) -> Option<Duration> {
        self.read_timeout
    }
}

fn merged(existing: &[String], added: Vec<String>) -> Vec<String> {
    let mut all = existing.to_vec();
    for entry in added {
        if !all.contains(&entry) {
            all.push(entry);
        }
    }
    all
}

fn valid_hosts<I, S>(hosts: I) -> Result<Vec<String>, PolicyError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut patterns: Vec<String> = Vec::new();
    for host in hosts {
        let pattern = host_pattern::normalise(host.as_ref())?;
        if !patterns.contains(&pattern) {
            patterns.push(pattern);
        }
    }
    Ok(patterns)
}

fn valid_ranges<I, S>(entries: I, allowed: bool) -> Result<Vec<String>, PolicyError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut valid: Vec<String> = Vec::new();
    for entry in entries {
        let range = entry.as_ref().trim();
        if !ranges::is_valid(range) {
            return Err(PolicyError::new(format!(
                "[{}] is not an address or an address/prefix range.",
                entry.as_ref()
            )));
        }
        // Every address, or every IPv4 one written as the IPv6 prefix that carries them.
        if allowed && (ranges::prefix_length(range) == 0 || ranges::covers_every_ipv4_address(range)) {
            return Err(PolicyError::new(format!(
                "[{range}] would allow every address and switch the guard off; do not guard the request instead."
            )));
        }
        if !valid.iter().any(|known| known == range) {
            valid.push(range.to_owned());
        }
    }
    Ok(valid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message<T: std::fmt::Debug>(result: Result<T, PolicyError>) -> String {
        result.expect_err("refused").to_string()
    }

    #[test]
    fn the_default_is_strict() {
        let policy = DestinationPolicy::new();
        assert_eq!(policy.allowed_schemes(), ["https"]);
        assert!(policy.blocks_app_hosts());
        assert!(!policy.redirect_policy().is_enabled());
        assert_eq!(policy.allowed_ports(), None);
    }

    #[test]
    fn invalid_values_are_refused_with_the_php_messages() {
        let policy = DestinationPolicy::new();
        assert_eq!(
            message(policy.clone().schemes(["ftp"])),
            "A scheme must be http or https, [ftp] given."
        );
        assert_eq!(
            message(policy.clone().schemes(Vec::<&str>::new())),
            "Allow at least one scheme."
        );
        assert_eq!(
            message(policy.clone().ports(Some([0]))),
            "A port must be an integer between 1 and 65535, [0] given."
        );
        assert_eq!(
            message(policy.clone().ports(Some(Vec::<u16>::new()))),
            "Allow at least one port, or pass None for any port."
        );
        assert_eq!(
            message(policy.clone().allow_hosts(Vec::<&str>::new())),
            "An empty allowlist would allow every host; call without_host_allowlist() to lift it."
        );
        assert_eq!(
            message(policy.clone().allow_ranges(["0.0.0.0/0"])),
            "[0.0.0.0/0] would allow every address and switch the guard off; do not guard the request instead."
        );
        assert_eq!(
            message(policy.clone().allow_ranges(["::ffff:0:0/96"])),
            "[::ffff:0:0/96] would allow every address and switch the guard off; do not guard the request instead."
        );
        assert_eq!(
            message(policy.clone().block_ranges(["nope"])),
            "[nope] is not an address or an address/prefix range."
        );
        assert_eq!(
            message(policy.clone().app_addresses(["nope"])),
            "[nope] is not an address."
        );
        assert_eq!(
            message(policy.clone().max_response_bytes(Some(0))),
            "A response cap must be at least 1 byte, [0] given."
        );
        assert_eq!(
            message(policy.clone().timeout(Some(Duration::ZERO))),
            "A time limit must be at least 1 second, [0] given."
        );
        assert_eq!(
            message(policy.read_timeout(Some(Duration::ZERO))),
            "A read timeout must be at least 1 second, [0] given."
        );
        assert_eq!(
            message(RedirectPolicy::none().max(11)),
            "A redirect limit must be between 0 and 10, [11] given."
        );
        assert_eq!(
            message(RedirectPolicy::none().with_statuses([200])),
            "A followed redirect status must be one of 301, 302, 303, 307 or 308, [200] given."
        );
        assert_eq!(
            message(RedirectPolicy::none().with_statuses([])),
            "Follow at least one redirect status, or turn redirects off."
        );
        assert_eq!(
            message(RedirectPolicy::none().forward_headers(["a b"])),
            "[a b] is not a header name."
        );
    }

    #[test]
    fn lists_merge_dedupe_and_clear() -> Result<(), PolicyError> {
        let policy = DestinationPolicy::new()
            .allow_http()
            .https_only()
            .ports(Some([8443, 443, 443]))?
            .allow_hosts(["A.example", "a.example"])?
            .block_hosts(["b.example"])?
            .block_hosts(["b.example", "c.example"])?
            .trust_private_hosts(["internal.test"])?
            .allow_ranges([" 10.0.0.0/8 "])?
            .block_ranges(["2606:4700::/32"])?
            .app_hosts(["app.test"])?
            .app_addresses(["::FFFF:7f00:1"])?
            .without_app_host_block()
            .max_response_bytes(Some(10))?
            .timeout(Some(Duration::from_secs(5)))?
            .read_timeout(Some(Duration::from_secs(2)))?;

        assert_eq!(policy.allowed_schemes(), ["https"]);
        assert_eq!(policy.allowed_ports(), Some(&[443, 8443][..]));
        assert_eq!(policy.allowed_hosts(), ["a.example"]);
        assert_eq!(policy.blocked_hosts(), ["b.example", "c.example"]);
        assert_eq!(policy.private_hosts(), ["internal.test"]);
        assert_eq!(policy.allowed_ranges(), ["10.0.0.0/8"]);
        assert_eq!(policy.blocked_ranges(), ["2606:4700::/32"]);
        assert_eq!(policy.app_host_names(), ["app.test"]);
        assert_eq!(policy.app_address_list(), ["::ffff:127.0.0.1"]);
        assert!(!policy.blocks_app_hosts());
        assert_eq!(policy.response_cap(), Some(10));
        assert_eq!(policy.time_limit(), Some(Duration::from_secs(5)));
        assert_eq!(policy.read_time_limit(), Some(Duration::from_secs(2)));

        let cleared = policy
            .without_host_allowlist()
            .without_private_hosts()
            .without_allowed_ranges()
            .ports(None::<Vec<u16>>)?;
        assert_eq!(cleared.allowed_hosts(), [] as [String; 0]);
        assert_eq!(cleared.private_hosts(), [] as [String; 0]);
        assert_eq!(cleared.allowed_ranges(), [] as [String; 0]);
        assert_eq!(cleared.allowed_ports(), None);
        Ok(())
    }

    #[test]
    fn redirect_policies_keep_their_choices() -> Result<(), PolicyError> {
        let redirects = RedirectPolicy::method_preserving(2, ["X-Api-Key", "x-api-key"])?
            .allowing_downgrade(true)
            .with_statuses([308, 301, 301])?;
        assert!(redirects.is_enabled());
        assert_eq!(redirects.max_redirects(), 2);
        assert_eq!(redirects.statuses(), [301, 308]);
        assert!(redirects.statuses_given());
        assert!(redirects.allows_downgrade());
        assert_eq!(redirects.forwarded_headers(), ["x-api-key"]);
        assert!(redirects.follows(301));
        assert!(!redirects.follows(302));
        assert!(!RedirectPolicy::default().follows(307));

        let policy = DestinationPolicy::new()
            .redirects(redirects.clone())
            .follow_redirects(4)?;
        assert_eq!(policy.redirect_policy().max_redirects(), 4);
        assert_eq!(policy.redirect_policy().statuses(), [301, 308]);
        Ok(())
    }
}
