//! A destination the guard let through, and how a connection is pinned to it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use laravel::http::client::reqwest;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::Serialize;

use crate::urls::bracketed;

/// A URL the guard vetted, and the only addresses its connection may reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VettedDestination {
    url: String,
    scheme: String,
    host: String,
    port: u16,
    ip_literal: bool,
    addresses: Vec<IpAddr>,
}

impl VettedDestination {
    pub(crate) fn new(
        url: String,
        scheme: String,
        host: String,
        port: u16,
        ip_literal: bool,
        addresses: Vec<IpAddr>,
    ) -> Self {
        Self {
            url,
            scheme,
            host,
            port,
            ip_literal,
            addresses,
        }
    }

    /// The canonical URL: the one to send the request to.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// `http` or `https`.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The canonical host (IPv6 unbracketed).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the host is an address.
    pub fn is_ip_literal(&self) -> bool {
        self.ip_literal
    }

    /// The vetted addresses, deduplicated, in the resolver's order.
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    /// `scheme://host:port`, the port always written: where credentials may go.
    pub fn origin(&self) -> String {
        format!("{}://{}:{}", self.scheme, bracketed(&self.host), self.port)
    }

    /// The pin as text, `host:port:addr,addr` (IPv6 bracketed), as curl's `CURLOPT_RESOLVE`
    /// writes it; `None` for an address literal, which dials itself.
    pub fn resolve_entry(&self) -> Option<String> {
        if self.ip_literal || self.addresses.is_empty() {
            return None;
        }
        let addresses: Vec<String> = self
            .addresses
            .iter()
            .map(|address| bracketed(&address.to_string()))
            .collect();
        Some(format!("{}:{}:{}", self.host, self.port, addresses.join(",")))
    }

    /// Whether `address` is one of the vetted ones (an IPv4-mapped address is its IPv4 address).
    pub fn connects_to(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.addresses.iter().any(|vetted| vetted.to_canonical() == address)
    }

    /// Pins a reqwest transport to this destination, for a library that builds its own client:
    /// the host resolves to the vetted addresses only (any other name fails to resolve), no
    /// proxy, no redirects, no retries and no pooled connection kept. Send exactly one request,
    /// to [`url`](Self::url), with it; vet the next hop (a redirect) again.
    pub fn pin(&self, transport: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        transport
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .dns_resolver(Arc::new(PinnedResolver {
                host: self.host.clone(),
                addresses: if self.ip_literal {
                    Vec::new()
                } else {
                    self.addresses.clone()
                },
            }))
    }
}

/// Answers the vetted host with the vetted addresses, and nothing else.
#[derive(Debug, Clone)]
struct PinnedResolver {
    host: String,
    addresses: Vec<IpAddr>,
}

impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let pinned = name.as_str().trim_end_matches('.').eq_ignore_ascii_case(&self.host) && !self.addresses.is_empty();
        let addresses: Vec<SocketAddr> = self
            .addresses
            .iter()
            .map(|address| SocketAddr::new(*address, 0))
            .collect();
        Box::pin(async move {
            if pinned {
                Ok(Box::new(addresses.into_iter()) as Addrs)
            } else {
                Err(Box::new(NotPinned) as Box<dyn std::error::Error + Send + Sync>)
            }
        })
    }
}

/// A name the pinned transport was asked to resolve that is not the vetted host.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("the connection is pinned to the vetted host only")]
pub(crate) struct NotPinned;

#[cfg(test)]
mod tests {
    use super::*;

    fn destination(ip_literal: bool, addresses: &[&str]) -> VettedDestination {
        VettedDestination::new(
            "https://a.example/".to_owned(),
            "https".to_owned(),
            if ip_literal {
                "2001:db8::1".to_owned()
            } else {
                "a.example".to_owned()
            },
            443,
            ip_literal,
            addresses.iter().filter_map(|address| address.parse().ok()).collect(),
        )
    }

    #[test]
    fn the_pin_is_written_as_curl_writes_it() {
        let vetted = destination(false, &["93.184.216.34", "2606:2800::1"]);
        assert_eq!(
            vetted.resolve_entry().as_deref(),
            Some("a.example:443:93.184.216.34,[2606:2800::1]")
        );
        assert_eq!(vetted.origin(), "https://a.example:443");
        assert_eq!(
            destination(true, &["2001:db8::1"]).origin(),
            "https://[2001:db8::1]:443"
        );
        assert_eq!(destination(true, &["2001:db8::1"]).resolve_entry(), None);
        assert_eq!(destination(false, &[]).resolve_entry(), None);
    }

    #[test]
    fn mapped_addresses_connect_as_their_ipv4_address() {
        let vetted = destination(false, &["93.184.216.34"]);
        assert!(vetted.connects_to("::ffff:93.184.216.34".parse().unwrap()));
        assert!(!vetted.connects_to("93.184.216.35".parse().unwrap()));
    }

    #[tokio::test]
    async fn the_resolver_answers_the_vetted_host_only() {
        let resolver = PinnedResolver {
            host: "a.example".to_owned(),
            addresses: vec!["93.184.216.34".parse().unwrap()],
        };
        let found: Vec<SocketAddr> = resolver.resolve("A.Example.".parse().unwrap()).await.unwrap().collect();
        assert_eq!(found, vec!["93.184.216.34:0".parse().unwrap()]);
        assert!(resolver.resolve("b.example".parse().unwrap()).await.is_err());
    }
}
