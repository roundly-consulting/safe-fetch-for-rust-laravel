//! A host resolver for tests: pinned answers, lookups recorded.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use package_toolkit_for_rust_laravel::async_trait;

use crate::{HostResolver, urls};

/// A [`HostResolver`] that answers from pins, for tests. A name it was not told about resolves to
/// nothing (or to [`answer_unknown_names_with`](Self::answer_unknown_names_with)).
///
/// [`SafeFetchFake`](crate::SafeFetchFake) has one (`fake.dns()`); to fake DNS alone, bind one:
/// `app.swap_as(dns.clone() as Arc<dyn HostResolver>)`.
///
/// ```
/// use safe_fetch_for_rust_laravel::FakeDns;
///
/// let dns = FakeDns::new();
/// dns.resolve("api.example.com", ["93.184.216.34"]).unresolvable("gone.example.com");
/// ```
#[derive(Debug, Default)]
pub struct FakeDns {
    state: Mutex<DnsState>,
}

#[derive(Debug, Default)]
struct DnsState {
    answers: HashMap<String, Vec<IpAddr>>,
    fallback: Vec<IpAddr>,
    lookups: Vec<String>,
}

impl FakeDns {
    /// A resolver that knows no name.
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, DnsState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `host` resolves to `addresses`.
    ///
    /// # Panics
    ///
    /// When `host` is no host name the guard would look up, or an address is none, or there are
    /// no addresses (use [`unresolvable`](Self::unresolvable)).
    pub fn resolve<I, S>(&self, host: &str, addresses: I) -> &Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let name = name_of(host);
        let mut pinned: Vec<IpAddr> = Vec::new();
        for address in addresses {
            let address = address_of(host, address.as_ref());
            if !pinned.contains(&address) {
                pinned.push(address);
            }
        }
        assert!(
            !pinned.is_empty(),
            "Pin at least one address for [{host}], or call unresolvable()."
        );
        self.state().answers.insert(name, pinned);
        self
    }

    /// `host` does not resolve.
    ///
    /// # Panics
    ///
    /// When `host` is no host name the guard would look up.
    pub fn unresolvable(&self, host: &str) -> &Self {
        let name = name_of(host);
        self.state().answers.insert(name, Vec::new());
        self
    }

    /// Every name it was not told about resolves to `addresses` (none by default).
    ///
    /// # Panics
    ///
    /// When an address is none.
    pub fn answer_unknown_names_with<I, S>(&self, addresses: I) -> &Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let fallback = addresses
            .into_iter()
            .map(|address| address_of("*", address.as_ref()))
            .collect();
        self.state().fallback = fallback;
        self
    }

    /// Every name looked up, in order.
    pub fn lookups(&self) -> Vec<String> {
        self.state().lookups.clone()
    }

    /// Asserts `host` was looked up.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_looked_up(&self, host: &str) {
        let name = name_of(host);
        let count = self.count_of(&name);
        assert!(count > 0, "Expected [{name}] to be looked up, but it was not.");
    }

    /// Asserts `host` was looked up `times` times.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_looked_up_times(&self, host: &str, times: usize) {
        let name = name_of(host);
        let count = self.count_of(&name);
        assert!(
            count == times,
            "Expected [{name}] to be looked up {times} time(s), but it was looked up {count} time(s)."
        );
    }

    /// Asserts `host` was never looked up.
    ///
    /// # Panics
    ///
    /// When it was.
    pub fn assert_not_looked_up(&self, host: &str) {
        let name = name_of(host);
        let count = self.count_of(&name);
        assert!(
            count == 0,
            "Expected [{name}] not to be looked up, but it was looked up {count} time(s)."
        );
    }

    /// Asserts no name was looked up.
    ///
    /// # Panics
    ///
    /// When one was.
    pub fn assert_nothing_looked_up(&self) {
        let lookups = self.lookups();
        assert!(
            lookups.is_empty(),
            "Expected no DNS lookups, but {} were made: {}.",
            lookups.len(),
            lookups.join(", ")
        );
    }

    fn count_of(&self, name: &str) -> usize {
        self.state()
            .lookups
            .iter()
            .filter(|looked_up| *looked_up == name)
            .count()
    }
}

#[async_trait]
impl HostResolver for FakeDns {
    async fn resolve(&self, host: &str) -> Vec<IpAddr> {
        let mut state = self.state();
        state.lookups.push(host.to_owned());
        state.answers.get(host).unwrap_or(&state.fallback).clone()
    }
}

/// The host as the guard looks it up.
fn name_of(host: &str) -> String {
    // Anything that would make it more than a host in a URL: a port, a path, credentials, brackets.
    let canonical = urls::canonical(&format!("http://{host}/"))
        .ok()
        .filter(|_| !host.contains(['/', '?', '#', '@', ':', '[', ']']))
        .unwrap_or_else(|| panic!("Cannot pin [{host}]: not a host name the guard would look up."));
    assert!(
        !canonical.is_ip_literal(),
        "Cannot pin [{host}]: it is an address, and the guard never looks an address up."
    );
    canonical.host().to_owned()
}

fn address_of(host: &str, address: &str) -> IpAddr {
    address
        .parse()
        .unwrap_or_else(|_| panic!("Cannot pin [{host}] to [{address}]: not an IP address."))
}
