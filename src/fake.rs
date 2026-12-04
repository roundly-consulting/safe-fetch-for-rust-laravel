//! The test double: the real guard over a fake DNS, recording every verdict, refusing to dial.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use package_toolkit_for_rust_laravel::async_trait;

use crate::actions::{DownloadUrl, FetchUrl, SendGuardedRequest};
use crate::data::{DownloadedFile, FetchOptions, FetchedResponse};
use crate::request::Sent;
use crate::urls::{self, CanonicalUrl};
use crate::{
    DestinationPolicy, FakeDns, GuardedRequest, GuardedResponse, GuardedStream, Reason, SafeFetchApi, SafeFetchError,
    SafeFetchManager, VettedDestination, Via,
};

/// The address an unknown name resolves to under the fake (`example.com`'s, a public one).
pub const FAKE_PUBLIC_ADDRESS: &str = "93.184.216.34";

/// One verdict the fake saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedVet {
    /// The URL as given.
    pub url: String,
    /// Where it was judged: `vet`, `allows`, `precheck`, or a hop (`request`, `fetch`,
    /// `download`).
    pub via: Via,
    /// The vetted destination, when it passed (a precheck has none).
    pub vetted: Option<VettedDestination>,
    /// Why it was refused.
    pub reason: Option<Reason>,
}

impl RecordedVet {
    /// Whether it was refused.
    pub fn refused(&self) -> bool {
        self.reason.is_some()
    }

    /// Whether it was a hop of a guarded request, `fetch` or `download`.
    pub fn is_hop(&self) -> bool {
        matches!(self.via, Via::Request | Via::Fetch | Via::Download)
    }
}

#[derive(Debug, Default)]
struct Records {
    vets: Vec<RecordedVet>,
    fetches: Vec<String>,
    downloads: Vec<String>,
}

/// A [`SafeFetchApi`] for tests: the real guard and policy over a [`FakeDns`] (an unknown name
/// resolves to a public address unless [`strict_dns`](Self::strict_dns)), every verdict
/// recorded. A guarded request still goes through Laravel's client, so answer it with
/// `client::fake()`; one that would reach the network fails
/// ([`SafeFetchError::UnfakedRequest`]) unless [`allow_real_requests`](Self::allow_real_requests).
///
/// ```ignore
/// let fake = Arc::new(SafeFetchFake::new());
/// app.swap_as(fake.clone() as Arc<dyn SafeFetchApi>);
/// fake.dns().resolve("hooks.example.com", ["93.184.216.34"]);
/// // … run the code under test …
/// fake.assert_refused("http://169.254.169.254/", Some(Reason::Blocked));
/// ```
#[derive(Debug)]
pub struct SafeFetchFake {
    manager: SafeFetchManager,
    dns: Arc<FakeDns>,
    real_requests: AtomicBool,
    records: Mutex<Records>,
}

impl Default for SafeFetchFake {
    fn default() -> Self {
        Self::new()
    }
}

impl SafeFetchFake {
    /// A fake whose DNS resolves unknown names to [`FAKE_PUBLIC_ADDRESS`].
    pub fn new() -> Self {
        let dns = Arc::new(FakeDns::new());
        dns.answer_unknown_names_with([FAKE_PUBLIC_ADDRESS]);
        Self {
            manager: SafeFetchManager::with_resolver(dns.clone()),
            dns,
            real_requests: AtomicBool::new(false),
            records: Mutex::new(Records::default()),
        }
    }

    /// The fake DNS: pin names, assert lookups.
    pub fn dns(&self) -> &FakeDns {
        &self.dns
    }

    /// Unknown names do not resolve.
    pub fn strict_dns(&self) -> &Self {
        self.dns.answer_unknown_names_with(Vec::<&str>::new());
        self
    }

    /// Let guarded requests reach the network (a local test server, say).
    pub fn allow_real_requests(&self) -> &Self {
        self.real_requests.store(true, Ordering::SeqCst);
        self
    }

    /// Every verdict, in order.
    pub fn recorded(&self) -> Vec<RecordedVet> {
        self.records().vets.clone()
    }

    fn records(&self) -> MutexGuard<'_, Records> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record<T>(&self, url: &str, via: Via, verdict: &Result<T, SafeFetchError>, vetted: Option<VettedDestination>) {
        let reason = verdict.as_ref().err().and_then(SafeFetchError::reason);
        self.records().vets.push(RecordedVet {
            url: url.to_owned(),
            via,
            vetted,
            reason,
        });
    }

    async fn judged(
        &self,
        url: &str,
        policy: &DestinationPolicy,
        via: Via,
    ) -> Result<VettedDestination, SafeFetchError> {
        let verdict = self.manager.vet_hop(url, policy, via).await;
        self.record(url, via, &verdict, verdict.as_ref().ok().cloned());
        verdict
    }

    fn policy_or(&self, policy: Option<&DestinationPolicy>) -> Result<DestinationPolicy, SafeFetchError> {
        match policy {
            Some(policy) => Ok(policy.clone()),
            None => self.manager.policy(),
        }
    }

    /// Asserts `url` was vetted (compared canonically).
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_vetted(&self, url: &str) {
        let seen = self.records().vets.iter().any(|vet| same_url(&vet.url, url));
        assert!(seen, "Expected [{url}] to be vetted, but it was not.");
    }

    /// Asserts a vetted URL matches `check`.
    ///
    /// # Panics
    ///
    /// When none does.
    pub fn assert_vetted_where(&self, check: impl Fn(&RecordedVet) -> bool) {
        let seen = self.records().vets.iter().any(check);
        assert!(seen, "Expected a URL matching the callback to be vetted, but none was.");
    }

    /// Asserts `url` was never vetted.
    ///
    /// # Panics
    ///
    /// When it was.
    pub fn assert_not_vetted(&self, url: &str) {
        let count = self.records().vets.iter().filter(|vet| same_url(&vet.url, url)).count();
        assert!(
            count == 0,
            "Expected [{url}] not to be vetted, but it was vetted {count} time(s)."
        );
    }

    /// Asserts `url` was refused, for `reason` when given.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_refused(&self, url: &str, reason: Option<Reason>) {
        let verdicts: Vec<RecordedVet> = self
            .records()
            .vets
            .iter()
            .filter(|vet| same_url(&vet.url, url))
            .cloned()
            .collect();
        let refused = verdicts
            .iter()
            .any(|vet| vet.refused() && (reason.is_none() || vet.reason == reason));
        if refused {
            return;
        }
        assert!(
            !verdicts.is_empty(),
            "Expected [{url}] to be refused, but it was never vetted."
        );
        let seen: Vec<&str> = verdicts
            .iter()
            .map(|vet| vet.reason.map_or("ok", Reason::as_str))
            .collect();
        let wanted = reason.map_or_else(String::new, |reason| format!(" ({reason})"));
        panic!(
            "Expected [{url}] to be refused{wanted}, but its verdicts were: {}.",
            seen.join(", ")
        );
    }

    /// Asserts `url` was fetched.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_fetched(&self, url: &str) {
        let seen = self.records().fetches.iter().any(|fetched| same_url(fetched, url));
        assert!(seen, "Expected [{url}] to be fetched, but it was not.");
    }

    /// Asserts a fetched URL matches `check`.
    ///
    /// # Panics
    ///
    /// When none does.
    pub fn assert_fetched_where(&self, check: impl Fn(&str) -> bool) {
        let seen = self.records().fetches.iter().any(|fetched| check(fetched));
        assert!(
            seen,
            "Expected a URL matching the callback to be fetched, but none was."
        );
    }

    /// Asserts nothing was fetched.
    ///
    /// # Panics
    ///
    /// When something was.
    pub fn assert_nothing_fetched(&self) {
        let fetches = self.records().fetches.clone();
        assert!(
            fetches.is_empty(),
            "Expected nothing to be fetched, but {} URL(s) were: {}.",
            fetches.len(),
            fetches.join(", ")
        );
    }

    /// Asserts `url` was downloaded.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    pub fn assert_downloaded(&self, url: &str) {
        let seen = self
            .records()
            .downloads
            .iter()
            .any(|downloaded| same_url(downloaded, url));
        assert!(seen, "Expected [{url}] to be downloaded, but it was not.");
    }

    /// Asserts a downloaded URL matches `check`.
    ///
    /// # Panics
    ///
    /// When none does.
    pub fn assert_downloaded_where(&self, check: impl Fn(&str) -> bool) {
        let seen = self.records().downloads.iter().any(|downloaded| check(downloaded));
        assert!(
            seen,
            "Expected a URL matching the callback to be downloaded, but none was."
        );
    }

    /// Asserts nothing was downloaded.
    ///
    /// # Panics
    ///
    /// When something was.
    pub fn assert_nothing_downloaded(&self) {
        let downloads = self.records().downloads.clone();
        assert!(
            downloads.is_empty(),
            "Expected nothing to be downloaded, but {} URL(s) were: {}.",
            downloads.len(),
            downloads.join(", ")
        );
    }

    /// Asserts nothing was refused.
    ///
    /// # Panics
    ///
    /// When something was.
    pub fn assert_nothing_refused(&self) {
        let refused: Vec<String> = self
            .records()
            .vets
            .iter()
            .filter(|vet| vet.refused())
            .map(|vet| format!("{} ({})", vet.url, vet.reason.map_or("", Reason::as_str)))
            .collect();
        assert!(
            refused.is_empty(),
            "Expected nothing to be refused, but {} URL(s) were: {}.",
            refused.len(),
            refused.join(", ")
        );
    }

    /// Asserts nothing was vetted.
    ///
    /// # Panics
    ///
    /// When something was.
    pub fn assert_nothing_vetted(&self) {
        let urls: Vec<String> = self.records().vets.iter().map(|vet| vet.url.clone()).collect();
        assert!(
            urls.is_empty(),
            "Expected nothing to be vetted, but {} URL(s) were: {}.",
            urls.len(),
            urls.join(", ")
        );
    }

    /// Asserts a guarded request passed the guard.
    ///
    /// # Panics
    ///
    /// When none did.
    pub fn assert_guarded_request_sent(&self) {
        let sent = self
            .records()
            .vets
            .iter()
            .any(|vet| vet.is_hop() && vet.vetted.is_some());
        assert!(sent, "Expected a guarded request to pass the guard, but none did.");
    }

    /// Asserts a guarded request whose vetted hop matches `check` passed the guard.
    ///
    /// # Panics
    ///
    /// When none did.
    pub fn assert_guarded_request_sent_where(&self, check: impl Fn(&VettedDestination) -> bool) {
        let sent = self
            .records()
            .vets
            .iter()
            .any(|vet| vet.is_hop() && vet.vetted.as_ref().is_some_and(&check));
        assert!(
            sent,
            "Expected a guarded request matching the callback to pass the guard, but none did."
        );
    }
}

/// The same URL as written, or canonically.
fn same_url(recorded: &str, expected: &str) -> bool {
    recorded == expected
        || match (urls::canonical(recorded), urls::canonical(expected)) {
            (Ok(recorded), Ok(expected)) => recorded.to_string() == expected.to_string(),
            _ => false,
        }
}

#[async_trait]
impl SafeFetchApi for SafeFetchFake {
    async fn vet(&self, url: &str, policy: Option<&DestinationPolicy>) -> Result<VettedDestination, SafeFetchError> {
        let policy = self.policy_or(policy)?;
        self.judged(url, &policy, Via::Vet).await
    }

    async fn allows(&self, url: &str, policy: Option<&DestinationPolicy>) -> bool {
        match self.policy_or(policy) {
            Ok(policy) => self.judged(url, &policy, Via::Allows).await.is_ok(),
            Err(_) => false,
        }
    }

    async fn precheck(&self, url: &str, policy: Option<&DestinationPolicy>) -> Result<CanonicalUrl, SafeFetchError> {
        let verdict = self.manager.precheck(url, policy).await;
        self.record(url, Via::Precheck, &verdict, None);
        verdict
    }

    async fn send(&self, request: GuardedRequest) -> Result<GuardedResponse, SafeFetchError> {
        match SendGuardedRequest::new().execute(self, request).await? {
            Sent::Response(response) => Ok(response),
            Sent::Stream(stream) => stream.into_truncated(None).await,
        }
    }

    async fn stream(&self, request: GuardedRequest) -> Result<GuardedStream, SafeFetchError> {
        match SendGuardedRequest::new().execute(self, request.streamed()).await? {
            Sent::Stream(stream) => Ok(stream),
            Sent::Response(_) => Err(SafeFetchError::invalid("A streamed request was read whole.")),
        }
    }

    async fn fetch(&self, url: &str, options: FetchOptions) -> Result<FetchedResponse, SafeFetchError> {
        self.records().fetches.push(url.to_owned());
        FetchUrl::new().execute(self, url, options).await
    }

    async fn download(&self, url: &str, path: &Path, options: FetchOptions) -> Result<DownloadedFile, SafeFetchError> {
        self.records().downloads.push(url.to_owned());
        DownloadUrl::new().execute(self, url, path, options).await
    }

    fn policy(&self) -> Result<DestinationPolicy, SafeFetchError> {
        self.manager.policy()
    }

    async fn vet_hop(
        &self,
        url: &str,
        policy: &DestinationPolicy,
        via: Via,
    ) -> Result<VettedDestination, SafeFetchError> {
        self.judged(url, policy, via).await
    }

    fn refuses_to_dial(&self) -> bool {
        !self.real_requests.load(Ordering::SeqCst)
    }
}
