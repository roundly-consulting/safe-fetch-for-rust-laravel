//! How the guard looks a host name up.

use std::net::IpAddr;

use package_toolkit_for_rust_laravel::async_trait;

/// Looks a host name up, once per vetting: the addresses it returns are the only ones the
/// request may connect to.
///
/// Bind your own with `app.instance_as(Arc::new(MyResolver) as Arc<dyn HostResolver>)` (a
/// resolver that asks a specific DNS server, say). The default is [`SystemHostResolver`].
#[async_trait]
pub trait HostResolver: Send + Sync {
    /// Every address `host` resolves to (IPv4 and IPv6); none when it does not resolve.
    async fn resolve(&self, host: &str) -> Vec<IpAddr>;
}

/// The operating system's resolver (`getaddrinfo`: the hosts file, then DNS; IPv4 and IPv6).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemHostResolver;

#[async_trait]
impl HostResolver for SystemHostResolver {
    async fn resolve(&self, host: &str) -> Vec<IpAddr> {
        let Ok(found) = tokio::net::lookup_host((host, 0)).await else {
            return Vec::new();
        };
        let mut addresses: Vec<IpAddr> = Vec::new();
        for address in found.map(|socket| socket.ip()) {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        addresses
    }
}
