//! The cookie jar a guarded request keeps between its hops: the PHP twin applies the request's jar
//! per hop, as Guzzle's own redirects do (Guzzle's `CookieJar` / `SetCookie` rules).
//!
//! Every send starts a fresh jar (Laravel's client does the same), optionally seeded with
//! [`GuardedRequest::with_cookies`](crate::GuardedRequest::with_cookies). Each hop's `Set-Cookie`
//! headers fill it; a cookie whose `Domain` the answering host doesn't match is dropped, so one origin
//! can't plant a cookie for another. Each later hop sends the cookies it matches by domain, path and
//! scheme.

use std::time::{SystemTime, UNIX_EPOCH};

use http::HeaderMap;

/// A cookie the jar holds: what a hop set, or what the request was given. Its `Debug` leaves the
/// value out.
#[derive(Clone, PartialEq, Eq)]
pub struct JarCookie {
    name: String,
    value: String,
    domain: String,
    path: String,
    secure: bool,
    /// Unix seconds; `None` for a session cookie.
    expires: Option<i64>,
}

impl std::fmt::Debug for JarCookie {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JarCookie")
            .field("name", &self.name)
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .finish_non_exhaustive()
    }
}

impl JarCookie {
    /// The name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// The domain it is sent to (the setting host when the cookie named none), and its subdomains.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The path it is sent under.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether it is sent over https only.
    pub fn secure(&self) -> bool {
        self.secure
    }

    fn expired(&self, now: i64) -> bool {
        self.expires.is_some_and(|expires| now >= expires)
    }

    /// Guzzle's `SetCookie::matchesDomain`.
    fn matches_domain(&self, host: &str) -> bool {
        let domain = self.domain.trim_start_matches('.').to_ascii_lowercase();
        let host = host.to_ascii_lowercase();
        if domain.is_empty() || host == domain {
            return true;
        }
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if bare.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        host.ends_with(&format!(".{domain}"))
    }

    /// Guzzle's `SetCookie::matchesPath` (RFC 6265 path-match).
    fn matches_path(&self, path: &str) -> bool {
        let own = self.path.as_str();
        if own == "/" || own == path {
            return true;
        }
        let Some(rest) = path.strip_prefix(own) else {
            return false;
        };
        own.ends_with('/') || rest.starts_with('/')
    }
}

/// Guzzle's `SetCookie::validate` name check: no byte of `[\x00-\x20\x22\x28-\x29\x2c\x2f\x3a-\x40\x5c\x7b\x7d\x7f]`.
fn valid_name(name: &str) -> bool {
    !name.bytes().any(
        |byte| matches!(byte, 0x00..=0x20 | 0x22 | 0x28 | 0x29 | 0x2c | 0x2f | 0x3a..=0x40 | 0x5c | 0x7b | 0x7d | 0x7f),
    )
}

/// The cookies of one send.
#[derive(Debug, Clone, Default)]
pub(crate) struct CookieJar {
    cookies: Vec<JarCookie>,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX))
}

/// The host and path of a URL; `None` for one that doesn't parse.
fn host_and_path(url: &str) -> Option<(url::Url, String, String)> {
    let parsed = url::Url::parse(url).ok()?;
    let host = parsed.host_str()?.to_owned();
    let path = match parsed.path() {
        "" => "/".to_owned(),
        path => path.to_owned(),
    };
    Some((parsed, host, path))
}

/// Guzzle's `CookieJar::getCookiePathFromRequest`: the request path up to its last `/`.
fn default_path(path: &str) -> String {
    match path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(last) => path[..last].to_owned(),
    }
}

impl CookieJar {
    /// A jar holding `cookies` for `domain` and its subdomains, on every path (Laravel's
    /// `withCookies($cookies, $domain)`).
    ///
    /// As Guzzle's `CookieJar::fromArray` (`SetCookie::validate`), a domain that is empty once
    /// whitespace and leading dots are stripped stores nothing (such a cookie would match every
    /// host), and a name with a control character, a space or one of `"(),/:;<=>?@\{}` is dropped.
    pub(crate) fn seeded(cookies: Vec<(String, String)>, domain: &str) -> Self {
        let mut jar = Self::default();
        if domain
            .trim_matches([' ', '\n', '\r', '\t', '\0', '\x0B'])
            .trim_start_matches('.')
            .is_empty()
        {
            return jar;
        }
        for (name, value) in cookies {
            if name.is_empty() || !valid_name(&name) {
                continue;
            }
            jar.store(JarCookie {
                name,
                value,
                domain: domain.to_owned(),
                path: "/".to_owned(),
                secure: false,
                expires: None,
            });
        }
        jar
    }

    /// The cookies held.
    pub(crate) fn cookies(&self) -> Vec<JarCookie> {
        let now = now();
        self.cookies
            .iter()
            .filter(|cookie| !cookie.expired(now))
            .cloned()
            .collect()
    }

    /// The `Cookie` header for a hop to `url`, when any cookie matches it.
    pub(crate) fn header_for(&self, url: &str) -> Option<String> {
        let (parsed, host, path) = host_and_path(url)?;
        let https = parsed.scheme() == "https";
        let now = now();
        let values: Vec<String> = self
            .cookies
            .iter()
            .filter(|cookie| {
                cookie.matches_path(&path)
                    && cookie.matches_domain(&host)
                    && !cookie.expired(now)
                    && (!cookie.secure || https)
            })
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect();
        (!values.is_empty()).then(|| values.join("; "))
    }

    /// Stores the `Set-Cookie` headers of the answer from `url`.
    pub(crate) fn extract(&mut self, url: &str, headers: &HeaderMap) {
        let Some((_, host, path)) = host_and_path(url) else {
            return;
        };
        for header in headers.get_all(http::header::SET_COOKIE) {
            let Some(cookie) = header
                .to_str()
                .ok()
                .and_then(|text| cookie::Cookie::parse(text.to_owned()).ok())
            else {
                continue;
            };
            let domain = cookie
                .domain()
                .map(|domain| domain.trim_start_matches('.').to_ascii_lowercase())
                .filter(|domain| !domain.is_empty())
                .unwrap_or_else(|| host.to_ascii_lowercase());
            let own_path = cookie
                .path()
                .filter(|own| own.starts_with('/'))
                .map_or_else(|| default_path(&path), str::to_owned);
            // Max-Age wins over Expires (RFC 6265 5.3); 0 or less expires the cookie now.
            let expires = match cookie.max_age() {
                Some(max_age) => Some(now().saturating_add(max_age.whole_seconds())),
                None => cookie
                    .expires_datetime()
                    .map(cookie::time::OffsetDateTime::unix_timestamp),
            };
            let stored = JarCookie {
                name: cookie.name().to_owned(),
                value: cookie.value().to_owned(),
                domain,
                path: own_path,
                secure: cookie.secure().unwrap_or(false),
                expires,
            };
            if stored.name.is_empty() || !stored.matches_domain(&host) {
                continue;
            }
            self.store(stored);
        }
    }

    /// Adds `cookie`, replacing the one with its name, domain and path.
    fn store(&mut self, cookie: JarCookie) {
        self.cookies
            .retain(|held| held.name != cookie.name || held.domain != cookie.domain || held.path != cookie.path);
        self.cookies.push(cookie);
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn answer(cookies: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for cookie in cookies {
            headers.append(http::header::SET_COOKIE, HeaderValue::from_str(cookie).unwrap());
        }
        headers
    }

    #[test]
    fn paths_domains_and_schemes_decide_what_is_sent() {
        let mut jar = CookieJar::default();
        jar.extract(
            "http://shop.example/account/login",
            &answer(&[
                "a=1",
                "b=2; Path=/account/orders",
                "c=3; Secure; Path=/",
                "d=4; Domain=.shop.example; Path=/",
                "e=5; Domain=other.example",
                "=6",
                "f=7; Path=relative",
            ]),
        );
        // `a` and `f` default to the request's directory, /account.
        assert_eq!(
            jar.header_for("http://shop.example/account/x").as_deref(),
            Some("a=1; d=4; f=7")
        );
        assert_eq!(
            jar.header_for("https://www.shop.example/account/orders/9").as_deref(),
            Some("a=1; b=2; c=3; d=4; f=7")
        );
        assert_eq!(jar.header_for("http://shop.example/accounts").as_deref(), Some("d=4"));
        assert_eq!(jar.header_for("http://elsewhere.example/").as_deref(), None);
        assert_eq!(jar.header_for("not a url"), None);
        assert_eq!(jar.cookies().len(), 5);
    }

    #[test]
    fn a_later_cookie_replaces_and_an_expired_one_deletes() {
        let mut jar = CookieJar::seeded(vec![("s".into(), "1".into()), (String::new(), "x".into())], "a.example");
        assert_eq!(jar.header_for("http://a.example/").as_deref(), Some("s=1"));
        jar.extract("http://a.example/", &answer(&["s=2; Domain=a.example; Path=/"]));
        assert_eq!(jar.header_for("http://a.example/").as_deref(), Some("s=2"));
        jar.extract(
            "http://a.example/",
            &answer(&["s=gone; Domain=a.example; Path=/; Max-Age=0"]),
        );
        assert_eq!(jar.header_for("http://a.example/"), None);
        jar.extract(
            "http://a.example/",
            &answer(&[
                "t=1; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT",
                "u=1; Path=/; Max-Age=60",
            ]),
        );
        assert_eq!(jar.header_for("http://a.example/").as_deref(), Some("u=1"));
        assert_eq!(jar.cookies().iter().map(JarCookie::name).collect::<Vec<_>>(), ["u"]);
    }

    #[test]
    fn addresses_match_only_themselves_and_debug_hides_values() {
        let mut jar = CookieJar::default();
        jar.extract("http://127.0.0.1/", &answer(&["ip=1; Path=/"]));
        jar.extract("http://[::1]/", &answer(&["v6=1; Path=/"]));
        // An address has no subdomains: a cookie can't widen itself to a suffix of one.
        jar.extract("http://127.0.0.1/", &answer(&["wide=1; Domain=0.0.1; Path=/"]));
        assert_eq!(jar.header_for("http://127.0.0.1/").as_deref(), Some("ip=1"));
        assert_eq!(jar.header_for("http://[::1]/").as_deref(), Some("v6=1"));
        let cookie = &jar.cookies()[0];
        assert_eq!(jar.cookies().len(), 2);
        assert_eq!(cookie.value(), "1");
        assert_eq!(cookie.path(), "/");
        assert!(!cookie.secure());
        assert!(!format!("{cookie:?}").contains("\"1\""));
    }
}
