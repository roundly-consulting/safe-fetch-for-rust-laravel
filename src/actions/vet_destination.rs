use std::sync::Arc;

use crate::events::DestinationRefused;
use crate::{DestinationPolicy, HostResolver, SafeFetchError, VettedDestination, Via, guard};

/// Vets a URL: its form, the policy and one DNS lookup, every address judged. A refusal
/// dispatches [`DestinationRefused`].
#[derive(Clone)]
pub struct VetDestination {
    resolver: Arc<dyn HostResolver>,
}

impl VetDestination {
    /// The action, looking names up with `resolver`.
    pub fn new(resolver: Arc<dyn HostResolver>) -> Self {
        Self { resolver }
    }

    /// The vetted destination: the canonical URL and the only addresses it may connect to.
    ///
    /// # Errors
    ///
    /// [`SafeFetchError::Rejected`] for a refused URL, [`SafeFetchError::Unavailable`] for a host
    /// that does not resolve.
    pub async fn execute(
        &self,
        url: &str,
        policy: &DestinationPolicy,
        via: Via,
    ) -> Result<VettedDestination, SafeFetchError> {
        let verdict = guard::vet(url, policy, self.resolver.as_ref()).await;
        if let Err(error) = &verdict {
            refused(error, via).await;
        }
        verdict
    }
}

/// Tells the listeners about a refusal.
pub(crate) async fn refused(error: &SafeFetchError, via: Via) {
    if let Some(refusal) = error.refused() {
        DestinationRefused {
            reason: refusal.reason(),
            host: refusal.host().to_owned(),
            blocked_by: refusal.blocked_by(),
            via,
        }
        .tell()
        .await;
    }
}
