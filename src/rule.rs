//! The `SafeUrl` validation rule.

use laravel::validation::{Field, InputValue, Message, RuleError, ValidationRule};
use package_toolkit_for_rust_laravel::translation;

use crate::DestinationPolicy;

/// Accepts a URL the guard lets through: vetted with a DNS lookup, or prechecked
/// ([`without_lookup`](Self::without_lookup)) for a form that should not wait on DNS. A request
/// is vetted again when it is sent.
///
/// ```ignore
/// #[validate(required, SafeUrl::new())]
/// webhook_url: String,
/// ```
#[derive(Debug, Clone, Default)]
pub struct SafeUrl {
    policy: Option<DestinationPolicy>,
    lookup: bool,
}

impl SafeUrl {
    /// Vetted under the configured policy, with a lookup.
    pub fn new() -> Self {
        Self {
            policy: None,
            lookup: true,
        }
    }

    /// Prechecked only: no DNS lookup.
    pub fn without_lookup() -> Self {
        Self {
            policy: None,
            lookup: false,
        }
    }

    /// Under `policy` rather than the configured one.
    #[must_use]
    pub fn policy(mut self, policy: DestinationPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Whether `url` passes.
    pub async fn passes(&self, url: &str) -> bool {
        let api = crate::api().await;
        if self.lookup {
            api.allows(url, self.policy.as_ref()).await
        } else {
            api.precheck(url, self.policy.as_ref()).await.is_ok()
        }
    }
}

impl ValidationRule for SafeUrl {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let passes = match field.value {
            None => return Ok(()),
            Some(InputValue::String(url)) => self.passes(url).await,
            Some(_) => false,
        };
        if passes {
            Ok(())
        } else {
            let line = translation::trans(&format!("{}::validation.safe_url", crate::NAMESPACE));
            Err(field.reject(Message::new(line)))
        }
    }
}
