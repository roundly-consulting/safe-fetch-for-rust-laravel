use super::vet_destination::refused;
use crate::urls::CanonicalUrl;
use crate::{DestinationPolicy, SafeFetchError, Via, guard};

/// Every check that needs no DNS (the URL's form, scheme, port, host lists, the app's own hosts,
/// an address literal's verdict): for a form that should not wait on DNS. A refusal dispatches
/// [`DestinationRefused`](crate::DestinationRefused).
#[derive(Debug, Clone, Copy, Default)]
pub struct PrecheckDestination;

impl PrecheckDestination {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// The canonical URL.
    ///
    /// # Errors
    ///
    /// [`SafeFetchError::Rejected`] for a refused URL.
    pub async fn execute(&self, url: &str, policy: &DestinationPolicy) -> Result<CanonicalUrl, SafeFetchError> {
        let verdict = guard::precheck(url, policy);
        if let Err(error) = &verdict {
            refused(error, Via::Precheck).await;
        }
        verdict
    }
}
