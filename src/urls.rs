//! URL canonicalising and redirect resolution: the parser the guard judges by, so a URL can be
//! read one way only.
//!
//! [`canonicalise`] refuses everything parsers disagree on (credentials, numeric and short IPv4
//! forms, `%` or whitespace in the authority, a `\`) and writes the host in its one normal form:
//! lowercase, punycode (UTS 46), no trailing dot, IPv6 compressed. The URL it returns is the one
//! the request is sent to. The rebuilt URL is then read by [`url::Url`], the parser the HTTP
//! client sends with; a scheme, host or port it reads differently is `non_canonical_host`, so the
//! guard never takes its verdict from another parser than the request's.
//!
//! ```
//! use safe_fetch_for_rust_laravel::{Reason, urls};
//!
//! let url = urls::canonicalise("HTTPS://Bücher.Example./a?b#c").unwrap();
//! assert_eq!(url.to_string(), "https://xn--bcher-kva.example/a?b");
//!
//! let refused = urls::canonicalise("http://2130706433/").unwrap_err();
//! assert_eq!(refused.reason(), Some(Reason::NonCanonicalHost));
//!
//! assert_eq!(
//!     urls::resolve_redirect("https://a.example/dir/page", "../x").unwrap(),
//!     "https://a.example/x",
//! );
//! ```

use std::fmt;
use std::net::IpAddr;

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

use crate::{Reason, SafeFetchError};

/// The redirect statuses the guard knows (and may follow, as the policy says).
pub const REDIRECT_STATUSES: [u16; 5] = [301, 302, 303, 307, 308];

/// A URL in the guard's normal form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalUrl {
    scheme: String,
    host: String,
    port: u16,
    ip_literal: bool,
    path_and_query: String,
}

impl CanonicalUrl {
    /// `http` or `https`.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The host: a lowercase ASCII name without a trailing dot, or an address (IPv6 unbracketed).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, the scheme's default when the URL names none.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the host is an address rather than a name.
    pub fn is_ip_literal(&self) -> bool {
        self.ip_literal
    }

    /// The path and query (the fragment is never sent), always starting with `/`.
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    /// `scheme://host:port`, the port always written.
    pub fn origin(&self) -> String {
        format!("{}://{}:{}", self.scheme, bracketed(&self.host), self.port)
    }

    fn default_port(&self) -> u16 {
        if self.scheme == "https" { 443 } else { 80 }
    }
}

impl fmt::Display for CanonicalUrl {
    /// The URL: the default port left out, an IPv6 host bracketed.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}://{}", self.scheme, bracketed(&self.host))?;
        if self.port != self.default_port() {
            write!(formatter, ":{}", self.port)?;
        }
        formatter.write_str(&self.path_and_query)
    }
}

/// An IPv6 host in brackets, anything else as it is.
pub(crate) fn bracketed(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Why a URL was refused, and the host it named when that was read already.
type Refused = (Reason, String);

fn refuse(reason: Reason) -> Refused {
    (reason, String::new())
}

/// The URL in the guard's normal form, or why it can't be one.
///
/// # Errors
///
/// A [`SafeFetchError::Rejected`] with the reason: `invalid_url`, `scheme` (not http(s)),
/// `credentials`, `non_canonical_host` or `port`.
pub fn canonicalise(url: &str) -> Result<CanonicalUrl, SafeFetchError> {
    canonical(url).map_err(|(reason, host)| SafeFetchError::rejected(reason, url, host, None))
}

pub(crate) fn canonical(url: &str) -> Result<CanonicalUrl, Refused> {
    let canonical = rules(url)?;
    confirm(&canonical)?;
    Ok(canonical)
}

/// The PHP twin's canonicaliser, rule for rule (`Support\UrlCanonicaliser`).
fn rules(url: &str) -> Result<CanonicalUrl, Refused> {
    if url.chars().any(|c| c <= '\u{1F}' || c == '\u{7F}') {
        return Err(refuse(Reason::InvalidUrl));
    }

    let Some((scheme, rest)) = split_scheme(url) else {
        return Err(refuse(Reason::InvalidUrl));
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(refuse(Reason::Scheme));
    }

    let Some(rest) = rest.strip_prefix("//") else {
        return Err(refuse(Reason::InvalidUrl));
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, remainder) = rest.split_at(end);
    if authority.is_empty() {
        return Err(refuse(Reason::InvalidUrl));
    }

    // A space, a backslash or `%`, or any other whitespace a WHATWG parser knows (U+FEFF
    // included, which IDNA would drop without a trace).
    if authority
        .chars()
        .any(|c| matches!(c, ' ' | '\\' | '%') || is_web_whitespace(c))
    {
        return Err(refuse(Reason::NonCanonicalHost));
    }
    if authority.contains('@') {
        return Err(refuse(Reason::Credentials));
    }

    let (host, port) = split_authority(authority)?;
    let port = port_of(port, &scheme)?;
    let (host, ip_literal) = host_of(host)?;

    if remainder.contains('\\') {
        return Err((Reason::InvalidUrl, host));
    }
    let path_and_query = &remainder[..remainder.find('#').unwrap_or(remainder.len())];

    Ok(CanonicalUrl {
        scheme,
        host,
        port,
        ip_literal,
        path_and_query: if path_and_query.starts_with('/') {
            path_and_query.to_owned()
        } else {
            format!("/{path_and_query}")
        },
    })
}

/// `^([A-Za-z][A-Za-z0-9+.\-]*):` and what follows it.
fn split_scheme(url: &str) -> Option<(&str, &str)> {
    let colon = url.find(':')?;
    let scheme = &url[..colon];
    let mut bytes = scheme.bytes();
    let valid = bytes.next().is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-'));
    valid.then(|| (scheme, &url[colon + 1..]))
}

/// The whitespace beyond ASCII space a WHATWG parser strips or splits on.
fn is_web_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{00A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}'
    )
}

fn split_authority(authority: &str) -> Result<(&str, Option<&str>), Refused> {
    if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return Err(refuse(Reason::NonCanonicalHost));
        };
        let after = &authority[close + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return Err(refuse(Reason::NonCanonicalHost));
        }
        return Ok((&authority[..=close], after.strip_prefix(':')));
    }

    // An IPv6 address without brackets: where it ends and a port begins is a guess.
    if authority.matches(':').count() > 1 {
        return Err(refuse(Reason::NonCanonicalHost));
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if host.is_empty() {
        return Err(refuse(Reason::InvalidUrl));
    }
    Ok((host, port))
}

fn port_of(port: Option<&str>, scheme: &str) -> Result<u16, Refused> {
    let Some(port) = port.filter(|port| !port.is_empty()) else {
        return Ok(if scheme == "https" { 443 } else { 80 });
    };
    if !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(refuse(Reason::InvalidUrl));
    }
    let digits = port.trim_start_matches('0');
    if digits.is_empty() || digits.len() > 5 {
        return Err(refuse(Reason::Port));
    }
    digits.parse::<u16>().map_err(|_| refuse(Reason::Port))
}

fn host_of(host: &str) -> Result<(String, bool), Refused> {
    if let Some(inner) = host.strip_prefix('[') {
        let address = inner.strip_suffix(']').unwrap_or(inner);
        return match address.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => Ok((v6.to_string(), true)),
            _ => Err(refuse(Reason::NonCanonicalHost)),
        };
    }
    if host.contains(['[', ']']) {
        return Err(refuse(Reason::NonCanonicalHost));
    }

    let converted = !host.is_ascii()
        || host
            .split('.')
            .any(|label| label.to_ascii_lowercase().starts_with("xn--"));
    let host = if converted { to_ascii(host)? } else { host.to_owned() };
    let mut host = host.to_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    let labels: Vec<&str> = host.split('.').collect();
    let last = labels.last().copied().unwrap_or_default();

    if is_numeric_label(last) {
        // Ends in a number, so every parser reads an IPv4 address: accepted only as the one
        // spelling all of them agree on, and only when it was typed as one (IDNA maps `８.８.８.８`
        // to it, and so normalises an address the guard refuses to normalise).
        if converted || labels.len() != 4 || !labels.iter().all(|label| is_decimal_octet(label)) {
            return Err(refuse(Reason::NonCanonicalHost));
        }
        return Ok((host, true));
    }

    let valid = labels.iter().all(|label| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-')
    });
    if !valid || host.len() > 253 {
        return Err(refuse(Reason::NonCanonicalHost));
    }
    Ok((host, false))
}

/// `^(0x[0-9a-f]*|[0-9]+)$`
fn is_numeric_label(label: &str) -> bool {
    match label.strip_prefix("0x") {
        Some(hex) => hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
        None => !label.is_empty() && label.bytes().all(|byte| byte.is_ascii_digit()),
    }
}

/// `^(0|[1-9][0-9]{0,2})$` and at most 255.
fn is_decimal_octet(label: &str) -> bool {
    let shape = label == "0" || (!label.starts_with('0') && (1..=3).contains(&label.len()));
    shape && label.bytes().all(|byte| byte.is_ascii_digit()) && label.parse::<u16>().is_ok_and(|octet| octet <= 255)
}

/// UTS 46 nontransitional `ToASCII` with the hyphen, bidi and joiner checks (PHP:
/// `idn_to_ascii(…, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ)`).
fn to_ascii(host: &str) -> Result<String, Refused> {
    let ascii = Uts46::new()
        .to_ascii(host.as_bytes(), AsciiDenyList::EMPTY, Hyphens::Check, DnsLength::Ignore)
        .map_err(|_| refuse(Reason::NonCanonicalHost))?;
    if !ascii.is_ascii() {
        return Err(refuse(Reason::NonCanonicalHost));
    }
    Ok(ascii.into_owned())
}

/// The client's own parser must read the rebuilt URL's scheme, host and port as the guard did.
fn confirm(canonical: &CanonicalUrl) -> Result<(), Refused> {
    let disagrees = || (Reason::NonCanonicalHost, canonical.host.clone());
    let parsed = url::Url::parse(&canonical.to_string()).map_err(|_| disagrees())?;
    let host_agrees = match parsed.host() {
        Some(url::Host::Domain(domain)) => !canonical.ip_literal && domain == canonical.host,
        Some(url::Host::Ipv4(v4)) => canonical.ip_literal && v4.to_string() == canonical.host,
        Some(url::Host::Ipv6(v6)) => canonical.ip_literal && v6.to_string() == canonical.host,
        None => false,
    };
    if parsed.scheme() != canonical.scheme || !host_agrees || parsed.port_or_known_default() != Some(canonical.port) {
        return Err(disagrees());
    }
    Ok(())
}

/// Where a redirect's `Location` leads from `base` (RFC 3986 §5.2; `%2e` counts as a dot, as
/// WHATWG parsers read it). An absolute location is returned as it is: the next hop is vetted
/// like the first.
///
/// # Errors
///
/// A [`SafeFetchError::Rejected`] (`invalid_url`) for a location with a control character or a
/// `\`, which parsers read differently.
pub fn resolve_redirect(base: &str, location: &str) -> Result<String, SafeFetchError> {
    if split_scheme(location).is_some() {
        return Ok(location.to_owned());
    }
    if location.chars().any(|c| c <= '\u{1F}' || c == '\u{7F}' || c == '\\') {
        return Err(SafeFetchError::rejected(
            Reason::InvalidUrl,
            location,
            String::new(),
            None,
        ));
    }

    let (scheme, rest) = split_scheme(base).unwrap_or(("http", base));
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, remainder) = rest.split_at(authority_end);
    let remainder = &remainder[..remainder.find('#').unwrap_or(remainder.len())];
    let (path, query) = match remainder.split_once('?') {
        Some((path, query)) => (path, format!("?{query}")),
        None => (remainder, String::new()),
    };
    let path = if path.is_empty() { "/" } else { path };

    if location.starts_with("//") {
        return Ok(format!("{scheme}:{location}"));
    }
    if location.is_empty() || location.starts_with('#') {
        // The same document: base path and query kept, as RFC 3986 §5.2.2 says.
        return Ok(format!("{scheme}://{authority}{path}{query}{location}"));
    }
    if location.starts_with('?') {
        return Ok(format!("{scheme}://{authority}{path}{location}"));
    }
    let reference = if location.starts_with('/') {
        location.to_owned()
    } else {
        format!("{}{location}", &path[..path.rfind('/').map_or(0, |slash| slash + 1)])
    };
    Ok(format!("{scheme}://{authority}{}", remove_dot_segments(&reference)))
}

fn remove_dot_segments(reference: &str) -> String {
    let cut = reference.find(['?', '#']).unwrap_or(reference.len());
    let (reference, query) = reference.split_at(cut);

    let mut output: Vec<&str> = Vec::new();
    let mut last = "";
    for segment in reference.split('/') {
        last = match segment.to_ascii_lowercase().as_str() {
            ".." | ".%2e" | "%2e." | "%2e%2e" => "..",
            "." | "%2e" => ".",
            _ => segment,
        };
        if last == ".." {
            if output.len() > 1 {
                output.pop();
            }
        } else if last != "." {
            output.push(segment);
        }
    }

    let mut path = output.join("/");
    if last == ".." || last == "." {
        path.push('/');
    }
    if path.is_empty() {
        path.push('/');
    }
    path + query
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verdict(url: &str) -> Result<String, Reason> {
        canonical(url).map(|url| url.to_string()).map_err(|(reason, _)| reason)
    }

    #[test]
    fn urls_are_written_in_one_form() {
        assert_eq!(
            verdict("HTTP://Example.COM.:080/a?b#c"),
            Ok("http://example.com/a?b".to_owned())
        );
        assert_eq!(
            verdict("https://example.com:8443"),
            Ok("https://example.com:8443/".to_owned())
        );
        assert_eq!(
            verdict("http://[2001:DB8:0::1]:81?x"),
            Ok("http://[2001:db8::1]:81/?x".to_owned())
        );
        assert_eq!(verdict("http://example.com:/"), Ok("http://example.com/".to_owned()));
    }

    #[test]
    fn hosts_parsers_disagree_on_are_refused() {
        assert_eq!(verdict("http://[::1"), Err(Reason::NonCanonicalHost));
        assert_eq!(verdict("http://[::1]x/"), Err(Reason::NonCanonicalHost));
        assert_eq!(verdict("http://[1.2.3.4]/"), Err(Reason::NonCanonicalHost));
        assert_eq!(verdict("http://a]b/"), Err(Reason::NonCanonicalHost));
        assert_eq!(verdict("http://a:1:2/"), Err(Reason::NonCanonicalHost));
        assert_eq!(verdict("http://:80/"), Err(Reason::InvalidUrl));
        assert_eq!(verdict("http://1.2.3.04/"), Err(Reason::NonCanonicalHost));
        assert_eq!(verdict("http://1.2.3.256/"), Err(Reason::NonCanonicalHost));
        assert_eq!(verdict("http://example.0x/"), Err(Reason::NonCanonicalHost));
        assert_eq!(
            verdict(&format!("http://{}.example/", "a".repeat(64))),
            Err(Reason::NonCanonicalHost)
        );
        // 253 characters in total is the most a host may have (as in PHP).
        assert!(verdict(&format!("http://{}/", ["a"; 127].join("."))).is_ok());
        assert_eq!(
            verdict(&format!("http://{}/", ["a"; 128].join("."))),
            Err(Reason::NonCanonicalHost)
        );
        assert_eq!(verdict("http://a.example:999999/"), Err(Reason::Port));
    }

    #[test]
    fn the_host_is_kept_for_a_later_refusal() {
        assert_eq!(
            canonical("http://a.example/a\\b"),
            Err((Reason::InvalidUrl, "a.example".to_owned()))
        );
    }

    #[test]
    fn redirect_bases_without_a_path_resolve() {
        assert_eq!(
            resolve_redirect("http://a.example", "b").ok(),
            Some("http://a.example/b".to_owned())
        );
        assert_eq!(
            resolve_redirect("http://a.example", "").ok(),
            Some("http://a.example/".to_owned())
        );
        assert_eq!(
            resolve_redirect("http://a.example/p?q#f", "?r").ok(),
            Some("http://a.example/p?r".to_owned())
        );
        assert_eq!(
            resolve_redirect("http://a.example/x/y", "z?q=../").ok(),
            Some("http://a.example/x/z?q=../".to_owned())
        );
    }
}
