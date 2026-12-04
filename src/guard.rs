//! The guard: the PHP twin's `DestinationGuard`, rule for rule and in the same order.

use std::net::IpAddr;

use crate::urls::{self, CanonicalUrl};
use crate::{BlockedBy, DestinationPolicy, HostResolver, Reason, SafeFetchError, VettedDestination};
use crate::{host_pattern, networks, ranges};

/// Every check that needs no DNS: the URL's form, scheme, port, host lists, the app's own hosts,
/// and an address literal's verdict.
pub(crate) fn precheck(url: &str, policy: &DestinationPolicy) -> Result<CanonicalUrl, SafeFetchError> {
    let canonical = urls::canonicalise(url)?;
    let host = canonical.host();
    let refuse =
        |reason: Reason, blocked_by: Option<BlockedBy>| SafeFetchError::rejected(reason, url, host, blocked_by);

    if !policy
        .allowed_schemes()
        .iter()
        .any(|scheme| scheme == canonical.scheme())
    {
        return Err(refuse(Reason::Scheme, None));
    }
    if policy
        .allowed_ports()
        .is_some_and(|ports| !ports.contains(&canonical.port()))
    {
        return Err(refuse(Reason::Port, None));
    }

    if canonical.is_ip_literal() {
        if policy.blocks_app_hosts()
            && policy
                .app_address_list()
                .iter()
                .any(|address| ranges::same(host, address))
        {
            return Err(refuse(Reason::Blocked, Some(BlockedBy::AppHost)));
        }
    } else {
        if host_pattern::matches(host, policy.blocked_hosts()) {
            return Err(refuse(Reason::Blocked, Some(BlockedBy::BlockedHost)));
        }
        if policy.blocks_app_hosts() && host_pattern::matches(host, policy.app_host_names()) {
            return Err(refuse(Reason::Blocked, Some(BlockedBy::AppHost)));
        }
    }

    // A strict allowlist names hosts, so an address literal is never on it: "only these hosts"
    // must not let `https://203.0.113.9/` through.
    if !policy.allowed_hosts().is_empty()
        && (canonical.is_ip_literal() || !host_pattern::matches(host, policy.allowed_hosts()))
    {
        return Err(refuse(Reason::NotAllowed, None));
    }

    if canonical.is_ip_literal() {
        judge(host, url, host, policy, false)?;
    } else if !host_pattern::matches(host, policy.private_hosts()) && networks::is_blocked_hostname(host) {
        return Err(refuse(Reason::Blocked, Some(BlockedBy::Hostname)));
    }

    Ok(canonical)
}

/// [`precheck`], then one lookup, every address judged: the addresses the connection may reach.
pub(crate) async fn vet(
    url: &str,
    policy: &DestinationPolicy,
    resolver: &dyn HostResolver,
) -> Result<VettedDestination, SafeFetchError> {
    let canonical = precheck(url, policy)?;
    let host = canonical.host();
    let private_host = !canonical.is_ip_literal() && host_pattern::matches(host, policy.private_hosts());

    let addresses: Vec<String> = if canonical.is_ip_literal() {
        vec![host.to_owned()]
    } else {
        resolver.resolve(host).await.iter().map(ToString::to_string).collect()
    };
    if addresses.is_empty() {
        return Err(SafeFetchError::unavailable(Reason::Unresolved, url, host));
    }

    let mut vetted: Vec<IpAddr> = Vec::new();
    for address in &addresses {
        let address = judge(address, url, host, policy, private_host)?;
        if !vetted.contains(&address) {
            vetted.push(address);
        }
    }

    Ok(VettedDestination::new(
        canonical.to_string(),
        canonical.scheme().to_owned(),
        host.to_owned(),
        canonical.port(),
        canonical.is_ip_literal(),
        vetted,
    ))
}

/// One address's verdict under the policy: the blocked ranges first, then the private table,
/// which an allowed range (or a trusted private host, metadata aside) exempts.
fn judge(
    address: &str,
    url: &str,
    host: &str,
    policy: &DestinationPolicy,
    private_host: bool,
) -> Result<IpAddr, SafeFetchError> {
    let refuse = |blocked_by| SafeFetchError::rejected(Reason::Blocked, url, host, Some(blocked_by));
    // A resolver answer that is no address is never dialled, whatever the policy trusts.
    let Some(parsed) = ranges::parse(address) else {
        return Err(refuse(BlockedBy::PrivateAddress));
    };
    let written = parsed.to_string();

    if ranges::contains(policy.blocked_ranges(), &written) {
        return Err(refuse(BlockedBy::BlockedRange));
    }
    let exempt =
        ranges::contains(policy.allowed_ranges(), &written) || (private_host && !networks::is_metadata(&written));
    if networks::is_private_address(parsed) && !exempt {
        return Err(refuse(BlockedBy::PrivateAddress));
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unparseable_answer_is_never_dialled() {
        let refused = judge(
            "nope",
            "http://a.example/",
            "a.example",
            &DestinationPolicy::new(),
            true,
        );
        assert!(refused.is_err_and(|error| error.blocked_by() == Some(BlockedBy::PrivateAddress)));
    }
}
