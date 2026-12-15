use std::path::Path;

use package_toolkit_for_rust_laravel::async_trait;

use crate::data::{DownloadedFile, FetchOptions, FetchedResponse};
use crate::urls::CanonicalUrl;
use crate::{
    DestinationPolicy, GuardedRequest, GuardedResponse, GuardedStream, SafeFetchError, VettedDestination, Via,
};

/// Everything the package offers an application: the SSRF guard for URLs that came from outside.
///
/// Every method that takes a policy uses the configured one for `None`.
#[async_trait]
pub trait SafeFetchApi: Send + Sync {
    /// Vets `url`: its form, the policy and one DNS lookup, every address judged.
    ///
    /// # Errors
    ///
    /// [`SafeFetchError::Rejected`] for a refused URL, [`SafeFetchError::Unavailable`] for a host
    /// that does not resolve.
    async fn vet(&self, url: &str, policy: Option<&DestinationPolicy>) -> Result<VettedDestination, SafeFetchError>;

    /// Whether [`vet`](Self::vet) lets `url` through.
    async fn allows(&self, url: &str, policy: Option<&DestinationPolicy>) -> bool;

    /// Every check that needs no DNS: for a form that should not wait on a lookup. The request
    /// is vetted again when it is sent.
    ///
    /// # Errors
    ///
    /// [`SafeFetchError::Rejected`] for a refused URL.
    async fn precheck(&self, url: &str, policy: Option<&DestinationPolicy>) -> Result<CanonicalUrl, SafeFetchError>;

    /// Sends a guarded request and reads its answer (see [`GuardedRequest::send`]).
    ///
    /// # Errors
    ///
    /// A refusal of any hop, the time budget spent, or a failed transfer.
    async fn send(&self, request: GuardedRequest) -> Result<GuardedResponse, SafeFetchError>;

    /// Sends a guarded request and opens its body as a stream (see [`GuardedRequest::stream`]).
    ///
    /// # Errors
    ///
    /// A refusal of any hop, the time budget spent, or a failed transfer; outside a running
    /// application, [`SafeFetchError::NoApplication`].
    async fn stream(&self, request: GuardedRequest) -> Result<GuardedStream, SafeFetchError>;

    /// Fetches `url` whole: a 2xx answer within the byte cap, or an error.
    ///
    /// # Errors
    ///
    /// A refusal, `status`, `too_large`, `timeout`, `connection`, `tls` or `protocol`; outside a
    /// running application, [`SafeFetchError::NoApplication`].
    async fn fetch(&self, url: &str, options: FetchOptions) -> Result<FetchedResponse, SafeFetchError>;

    /// Downloads `url` into the file at `path`, replaced only once the whole body arrived.
    ///
    /// # Errors
    ///
    /// As [`fetch`](Self::fetch) does, or a path that can't be written.
    async fn download(&self, url: &str, path: &Path, options: FetchOptions) -> Result<DownloadedFile, SafeFetchError>;

    /// The configured policy (`safe-fetch` settings and `APP_URL`).
    ///
    /// # Errors
    ///
    /// When a setting holds a value the guard can't use (the provider's boot check stops such an
    /// application first).
    fn policy(&self) -> Result<DestinationPolicy, SafeFetchError>;

    /// Vets one hop of a guarded request, `fetch` or `download`.
    ///
    /// # Errors
    ///
    /// As [`vet`](Self::vet) does.
    #[doc(hidden)]
    async fn vet_hop(
        &self,
        url: &str,
        policy: &DestinationPolicy,
        via: Via,
    ) -> Result<VettedDestination, SafeFetchError>;

    /// Whether a guarded request must not reach the network (the fake's default).
    #[doc(hidden)]
    fn refuses_to_dial(&self) -> bool {
        false
    }
}
