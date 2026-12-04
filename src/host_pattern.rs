//! Host names and `*.sub.domain` patterns, written the way the canonicaliser writes a host.

use crate::PolicyError;
use crate::urls;

/// The pattern in its normal form (`*.` kept, the name canonicalised), or why it is none.
pub(crate) fn normalise(pattern: &str) -> Result<String, PolicyError> {
    let pattern = pattern.trim();
    let wildcard = pattern.starts_with("*.");
    let name = if wildcard { &pattern[2..] } else { pattern };
    let not_a_host = || PolicyError::new(format!("[{pattern}] is not a host name or a *.host.name pattern."));

    if name.is_empty()
        || name
            .chars()
            .any(|c| matches!(c, '*' | '/' | '?' | '#' | '@' | ':' | '[' | ']' | '\\') || c.is_whitespace())
    {
        return Err(not_a_host());
    }
    let canonical = urls::canonical(&format!("http://{name}/")).map_err(|_| not_a_host())?;
    if canonical.is_ip_literal() {
        return Err(PolicyError::new(format!(
            "[{pattern}] is an address: list it under the ranges instead."
        )));
    }
    Ok(format!("{}{}", if wildcard { "*." } else { "" }, canonical.host()))
}

/// Whether `host` matches one of the (normalised) patterns; `*.example.com` matches every name
/// below `example.com`, never `example.com` itself.
pub(crate) fn matches<S: AsRef<str>>(host: &str, patterns: &[S]) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    patterns.iter().any(|pattern| {
        let pattern = pattern.as_ref();
        match pattern.strip_prefix('*') {
            Some(suffix) => host.ends_with(suffix) && host.len() > suffix.len(),
            None => host == pattern,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_are_written_like_hosts() {
        assert_eq!(
            normalise(" *.Bücher.Example. ").ok().as_deref(),
            Some("*.xn--bcher-kva.example")
        );
        assert_eq!(normalise("API.example").ok().as_deref(), Some("api.example"));
        assert!(normalise("*.").is_err());
        assert!(normalise("a/b").is_err());
        assert!(normalise("a b").is_err());
        assert!(normalise("a..b").is_err());
        assert!(
            normalise("10.0.0.1")
                .is_err_and(|error| error.to_string() == "[10.0.0.1] is an address: list it under the ranges instead.")
        );
    }

    #[test]
    fn wildcards_match_below_their_domain() {
        let patterns = ["*.example.com", "exact.test"];
        assert!(matches("a.example.com", &patterns));
        assert!(matches("A.B.Example.com.", &patterns));
        assert!(!matches("example.com", &patterns));
        assert!(!matches("badexample.com", &patterns));
        assert!(matches("exact.test", &patterns));
        assert!(!matches("sub.exact.test", &patterns));
    }
}
