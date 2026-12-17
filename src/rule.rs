//! The `SafeUrl` validation rule.

use laravel::validation::{Field, Message, RuleError, ValidationRule};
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
    allow_http: bool,
}

impl SafeUrl {
    /// Vetted under the configured policy, with a lookup.
    pub fn new() -> Self {
        Self {
            policy: None,
            lookup: true,
            allow_http: false,
        }
    }

    /// Prechecked only: no DNS lookup.
    pub fn without_lookup() -> Self {
        Self {
            policy: None,
            lookup: false,
            allow_http: false,
        }
    }

    /// Under `policy` rather than the configured one.
    #[must_use]
    pub fn policy(mut self, policy: DestinationPolicy) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Accept `http` as well, under the configured policy (or the one given): PHP's
    /// `safe_url:http`. Everything else the policy says (host lists, blocked ranges, the app's
    /// own hosts, ports) still applies.
    #[must_use]
    pub fn allow_http(mut self) -> Self {
        self.allow_http = true;
        self
    }

    /// Whether `url` passes.
    pub async fn passes(&self, url: &str) -> bool {
        let api = crate::api().await;
        let policy = if self.allow_http {
            let base = match &self.policy {
                Some(policy) => policy.clone(),
                None => match api.policy() {
                    Ok(policy) => policy,
                    Err(_) => return false,
                },
            };
            Some(base.allow_http())
        } else {
            self.policy.clone()
        };
        if self.lookup {
            api.allows(url, policy.as_ref()).await
        } else {
            api.precheck(url, policy.as_ref()).await.is_ok()
        }
    }
}

impl ValidationRule for SafeUrl {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(value) = field.value else {
            return Ok(());
        };
        let passes = match value.as_str() {
            Some(url) => self.passes(url).await,
            None => false,
        };
        if passes {
            Ok(())
        } else {
            let line = translation::trans(&format!("{}::validation.safe_url", crate::NAMESPACE));
            Err(field.reject(Message::new(line)))
        }
    }
}
