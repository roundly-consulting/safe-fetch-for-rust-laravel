//! The `safe-fetch:check` console command (same name, arguments and options as the PHP twin).

use laravel::console::{Console, command};
use laravel::container::Inject;
use serde_json::json;

use crate::{SafeFetchApi, SafeFetchConfig, ranges};

/// Judge a URL the way the SSRF guard would, or check the environment it runs in.
#[command("safe-fetch:check")]
pub async fn check(
    /// The URL to judge.
    url: Option<String>,
    /// Allow http for this check only.
    #[arg(long)]
    http: bool,
    /// Print the verdict or the environment check as JSON.
    #[arg(long)]
    json: bool,
    console: &mut Console,
    safe_fetch: Inject<dyn SafeFetchApi>,
) -> laravel::Result<u8> {
    match url.filter(|url| !url.is_empty()) {
        Some(url) => Ok(judge(&*safe_fetch, &url, http, json, console).await),
        None => Ok(doctor(&*safe_fetch, json, console)),
    }
}

async fn judge(safe_fetch: &dyn SafeFetchApi, url: &str, http: bool, json: bool, console: &mut Console) -> u8 {
    let verdict = match safe_fetch.policy() {
        Ok(policy) => {
            let policy = if http { policy.allow_http() } else { policy };
            safe_fetch.vet(url, Some(&policy)).await
        }
        Err(error) => Err(error),
    };
    match verdict {
        Err(error) => {
            let reason = error.reason().map(crate::Reason::as_str);
            let blocked_by = error.blocked_by().map(crate::BlockedBy::as_str);
            if json {
                print_json(
                    console,
                    &json!({
                        "allowed": false,
                        "reason": reason,
                        "retryable": error.retryable(),
                        "blocked_by": blocked_by,
                    }),
                );
                return 1;
            }
            match reason {
                Some(reason) => console.error(format!("Refused: {reason}.")),
                None => console.error(error.to_string()),
            }
            if let Some(blocked_by) = blocked_by {
                console.line(format!("Blocked by: {blocked_by}"));
            }
            1
        }
        Ok(vetted) => {
            let addresses: Vec<String> = vetted.addresses().iter().map(ToString::to_string).collect();
            if json {
                print_json(
                    console,
                    &json!({
                        "allowed": true,
                        "url": vetted.url(),
                        "addresses": addresses,
                        "pinned_as": vetted.resolve_entry(),
                    }),
                );
                return 0;
            }
            console.info("Allowed.");
            console.line(format!("URL: {}", vetted.url()));
            console.line(format!("Addresses: {}", addresses.join(", ")));
            console.line(format!(
                "Pinned as: {}",
                vetted
                    .resolve_entry()
                    .unwrap_or_else(|| "address literal, nothing to resolve".to_owned())
            ));
            0
        }
    }
}

fn doctor(safe_fetch: &dyn SafeFetchApi, json: bool, console: &mut Console) -> u8 {
    let (configuration, warnings) = match safe_fetch.policy() {
        Ok(policy) => (None, warnings(&policy)),
        Err(error) => (Some(format!("The configuration is invalid: {error}")), Vec::new()),
    };
    let errors: Vec<String> = configuration.iter().cloned().collect();

    if json {
        print_json(
            console,
            &json!({
                "dns_pinning": true,
                "pinning": "resolver",
                "international_host_names": true,
                "configuration_valid": configuration.is_none(),
                "errors": errors,
                "warnings": warnings,
            }),
        );
        return u8::from(!errors.is_empty());
    }

    console.line("DNS pinning: on (the transport resolves only the vetted host, to the vetted addresses)");
    console.line("International host names: on (UTS 46)");
    if let Some(configuration) = configuration {
        console.error(configuration);
        return 1;
    }
    console.line("Configuration: valid");
    for warning in &warnings {
        console.warn(warning);
    }
    0
}

fn warnings(policy: &crate::DestinationPolicy) -> Vec<String> {
    let mut warnings = Vec::new();
    if policy.allowed_schemes().iter().any(|scheme| scheme == "http") && laravel::config().app.env.is_production() {
        warnings.push(
            "http is allowed in production (safe-fetch.allow_http): requests can be read and changed on the way."
                .to_owned(),
        );
    }
    let broad = policy
        .allowed_ranges()
        .iter()
        .filter(|range| {
            ranges::ipv4_prefix_length(range).unwrap_or(8) < 8
                || (ranges::is_ipv6(range) && ranges::prefix_length(range) < 32)
        })
        .count();
    if broad > 0 {
        warnings.push(format!(
            "{broad} allowed range(s) are broader than /8 (IPv4) or /32 (IPv6) (safe-fetch.ranges.allowed)."
        ));
    }
    if policy.blocks_app_hosts() && SafeFetchConfig::app_url_unreadable(&laravel::config().app.url) {
        warnings.push(
            "app.url names no host the guard can read, so the app's own host is not refused (safe-fetch.app_hosts.block)."
                .to_owned(),
        );
    }
    let redirects = policy.redirect_policy();
    if redirects.is_enabled() && redirects.allows_downgrade() {
        warnings.push("Redirects may drop from https to http (safe-fetch.redirects.allow_downgrade).".to_owned());
    }
    warnings
}

fn print_json(console: &mut Console, report: &serde_json::Value) {
    console.line(serde_json::to_string_pretty(report).unwrap_or_default());
}
