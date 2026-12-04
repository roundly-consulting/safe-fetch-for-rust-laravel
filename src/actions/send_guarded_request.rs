use crate::request::{self, GuardedRequest, Sent};
use crate::{SafeFetchApi, SafeFetchError};

/// Sends a guarded request: every hop vetted through `api` (so a fake sees it) and pinned to its
/// vetted addresses, redirects followed under the policy, one time budget.
#[derive(Debug, Clone, Copy, Default)]
pub struct SendGuardedRequest;

impl SendGuardedRequest {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// The answer, its body read (cut at the policy's `max_response_bytes` and marked
    /// truncated), or, for a [streamed](GuardedRequest::stream) request, the opened body.
    ///
    /// # Errors
    ///
    /// A refusal of any hop, the time budget spent, or a failed transfer.
    pub async fn execute(&self, api: &dyn SafeFetchApi, request: GuardedRequest) -> Result<Sent, SafeFetchError> {
        let streamed = request.is_streamed();
        let policy = match request.policy_given() {
            Some(policy) => policy.clone(),
            None => api.policy()?,
        };
        let opened = request::open(api, request.policy(policy.clone())).await?;
        if streamed {
            Ok(Sent::Stream(opened))
        } else {
            opened.into_truncated(policy.response_cap()).await.map(Sent::Response)
        }
    }
}
