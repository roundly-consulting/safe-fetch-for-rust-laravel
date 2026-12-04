//! Events the guard dispatches.

use laravel::event::Event;

use crate::{BlockedBy, Reason, Via};

/// The guard refused a destination. For alerting: an attempt on private addresses shows up here
/// whether it came through a form, a guarded request or `fetch`.
///
/// It carries the host, never the URL (which may hold a token).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Event)]
pub struct DestinationRefused {
    /// Why.
    pub reason: Reason,
    /// The host the URL named (empty when it was never read).
    pub host: String,
    /// Which rule refused a `blocked` destination.
    pub blocked_by: Option<BlockedBy>,
    /// Where it was judged.
    pub via: Via,
}

impl DestinationRefused {
    /// Dispatches the event inside an application; outside one (a plain unit test) there is no
    /// one to tell.
    pub(crate) async fn tell(self) {
        if laravel::context::Context::current().is_some() {
            // The refusal is the caller's answer either way: a listener that fails can't turn it
            // into an allowed request, so its error is only reported.
            if let Err(error) = self.dispatch().await {
                tracing::warn!(%error, "a DestinationRefused listener failed");
            }
        }
    }
}
