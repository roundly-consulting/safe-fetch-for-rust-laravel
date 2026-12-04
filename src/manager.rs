use std::path::Path;
use std::sync::Arc;

use laravel::context::Context;
use package_toolkit_for_rust_laravel::async_trait;

use crate::actions::{DownloadUrl, FetchUrl, PrecheckDestination, SendGuardedRequest, VetDestination};
use crate::data::{DownloadedFile, FetchOptions, FetchedResponse};
use crate::request::Sent;
use crate::urls::CanonicalUrl;
use crate::{
    DestinationPolicy, GuardedRequest, GuardedResponse, GuardedStream, HostResolver, SafeFetchApi, SafeFetchConfig,
    SafeFetchError, SystemHostResolver, VettedDestination, Via,
};

/// The package's API: thin methods that run an action each.
#[derive(Clone, Default)]
pub struct SafeFetchManager {
    resolver: Option<Arc<dyn HostResolver>>,
}

impl std::fmt::Debug for SafeFetchManager {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SafeFetchManager")
            .field("resolver", &self.resolver.as_ref().map(|_| "custom"))
            .finish()
    }
}

impl SafeFetchManager {
    /// The manager, looking names up with the container's [`HostResolver`] (or the system's).
    pub fn new() -> Self {
        Self::default()
    }

    /// The manager, looking names up with `resolver`.
    pub fn with_resolver(resolver: Arc<dyn HostResolver>) -> Self {
        Self {
            resolver: Some(resolver),
        }
    }

    async fn resolver(&self) -> Arc<dyn HostResolver> {
        if let Some(resolver) = &self.resolver {
            return resolver.clone();
        }
        if Context::current().is_some()
            && let Ok(resolver) = laravel::resolve::<dyn HostResolver>().await
        {
            return Arc::from(resolver);
        }
        Arc::new(SystemHostResolver)
    }

    async fn vet_via(
        &self,
        url: &str,
        policy: &DestinationPolicy,
        via: Via,
    ) -> Result<VettedDestination, SafeFetchError> {
        VetDestination::new(self.resolver().await)
            .execute(url, policy, via)
            .await
    }

    async fn with_policy<T, F>(
        &self,
        policy: Option<&DestinationPolicy>,
        run: impl FnOnce(DestinationPolicy) -> F,
    ) -> Result<T, SafeFetchError>
    where
        F: Future<Output = Result<T, SafeFetchError>>,
    {
        let policy = match policy {
            Some(policy) => policy.clone(),
            None => self.policy()?,
        };
        run(policy).await
    }
}

#[async_trait]
impl SafeFetchApi for SafeFetchManager {
    async fn vet(&self, url: &str, policy: Option<&DestinationPolicy>) -> Result<VettedDestination, SafeFetchError> {
        self.with_policy(
            policy,
            |policy| async move { self.vet_via(url, &policy, Via::Vet).await },
        )
        .await
    }

    async fn allows(&self, url: &str, policy: Option<&DestinationPolicy>) -> bool {
        self.with_policy(
            policy,
            |policy| async move { self.vet_via(url, &policy, Via::Allows).await },
        )
        .await
        .is_ok()
    }

    async fn precheck(&self, url: &str, policy: Option<&DestinationPolicy>) -> Result<CanonicalUrl, SafeFetchError> {
        self.with_policy(policy, |policy| async move {
            PrecheckDestination::new().execute(url, &policy).await
        })
        .await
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
        FetchUrl::new().execute(self, url, options).await
    }

    async fn download(&self, url: &str, path: &Path, options: FetchOptions) -> Result<DownloadedFile, SafeFetchError> {
        DownloadUrl::new().execute(self, url, path, options).await
    }

    fn policy(&self) -> Result<DestinationPolicy, SafeFetchError> {
        configured_policy()
    }

    async fn vet_hop(
        &self,
        url: &str,
        policy: &DestinationPolicy,
        via: Via,
    ) -> Result<VettedDestination, SafeFetchError> {
        self.vet_via(url, policy, via).await
    }
}

/// The configured policy: the `safe-fetch` settings and `APP_URL`.
pub(crate) fn configured_policy() -> Result<DestinationPolicy, SafeFetchError> {
    let app_url = Context::current().map_or_else(String::new, |_| laravel::config().app.url.clone());
    SafeFetchConfig::current()
        .policy(&app_url)
        .map_err(|error| SafeFetchError::invalid(error.to_string()))
}
