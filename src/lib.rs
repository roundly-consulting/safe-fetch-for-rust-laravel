//! # Safe Fetch for Rust Laravel
//!
//! SSRF protection for outbound HTTP to URLs that came from outside (webhooks, link previews,
//! imports by URL). Every URL is canonicalised strictly, every address it resolves to is checked
//! against private, loopback, cloud-metadata and reserved networks, the connection is pinned to
//! the addresses that passed (so DNS rebinding has nothing to rebind), and every redirect hop is
//! vetted again.
//!
//! - [`safe_fetch()`] resolves the [`SafeFetchApi`]: `vet`, `allows`, `precheck`, `fetch`,
//!   `download`, and guarded requests ([`GuardedRequest`]).
//! - [`DestinationPolicy`] says what may pass; the configured one is read from the
//!   `SAFE_FETCH_*` settings ([`SafeFetchConfig`]).
//! - [`SafeUrl`] validates a submitted URL; `safe-fetch:check` judges one from the console.
//! - [`SafeFetchFake`] and [`FakeDns`] test code that fetches.
//!
//! The blocked-network table ([`networks`]) is a contract shared with the PHP twin
//! `roundly-consulting/safe-fetch-for-laravel`: both give the same verdict for every vector.

pub mod actions;
pub mod data;
pub mod networks;
pub mod urls;

mod commands;
mod config;
mod contract;
mod cookies;
mod error;
mod events;
mod fake;
mod fake_dns;
mod guard;
mod host_pattern;
mod manager;
mod policy;
mod provider;
mod ranges;
mod reason;
mod request;
mod resolver;
mod rule;
mod transfer;
mod vetted;

use std::sync::Arc;

use laravel::container::Inject;
use laravel::context::Context;

pub use config::SafeFetchConfig;
pub use contract::SafeFetchApi;
pub use cookies::JarCookie;
/// The enum helpers trait (`Reason::cases()`, `Reason::to_options()` …), re-exported so hosts need no
/// extra dependency to call them.
pub use enums_for_rust_laravel::Helpers;
pub use error::{Refusal, SafeFetchError};
pub use events::DestinationRefused;
pub use fake::{FAKE_PUBLIC_ADDRESS, RecordedVet, SafeFetchFake};
pub use fake_dns::FakeDns;
pub use manager::SafeFetchManager;
pub use package_toolkit_for_rust_laravel::async_trait;
pub use policy::{DestinationPolicy, PolicyError, RedirectPolicy};
pub use provider::SafeFetchServiceProvider;
pub use reason::{BlockedBy, Reason, Via};
pub use request::{GuardedRequest, GuardedResponse, GuardedStream, Sent, TRUNCATED_HEADER};
pub use resolver::{HostResolver, SystemHostResolver};
pub use rule::SafeUrl;
pub use vetted::VettedDestination;

/// The package's translation namespace (`safe-fetch::messages.blocked`).
pub const NAMESPACE: &str = "safe-fetch";

/// The package's API from the container.
///
/// # Errors
///
/// [`NoApplication`](package_toolkit_for_rust_laravel::app::NoApplication) outside a running
/// application, or when the provider isn't registered.
pub async fn safe_fetch() -> laravel::Result<Inject<dyn SafeFetchApi>> {
    package_toolkit_for_rust_laravel::app::resolve::<dyn SafeFetchApi>().await
}

/// The container's API inside an application (a swapped fake included), the manager outside one,
/// where vetting works and a send refuses with [`SafeFetchError::NoApplication`].
pub(crate) async fn api() -> Arc<dyn SafeFetchApi> {
    if Context::current().is_some()
        && let Ok(api) = laravel::resolve::<dyn SafeFetchApi>().await
    {
        return Arc::from(api);
    }
    Arc::new(SafeFetchManager::new())
}
