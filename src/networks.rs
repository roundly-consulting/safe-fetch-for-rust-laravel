//! The blocked-network table: the addresses no untrusted URL may reach (private, loopback,
//! link-local cloud metadata at 169.254.169.254, carrier-grade NAT, multicast, documentation and
//! reserved ranges, IPv4 and IPv6 alike), plus the host names that always mean the machine itself.
//!
//! An IPv6 address that carries an IPv4 one (IPv4-mapped `::ffff:a.b.c.d`, IPv4-compatible, NAT64,
//! IPv4-translated, 6to4) is judged by the IPv4 address it carries.
//!
//! This table is a contract shared with the PHP and Node twins: `blocked-networks.json` holds it
//! and its vectors, and the contract test runs every vector against this module.
//!
//! Pure: no configuration is read here. The policy (allowed and blocked ranges, private hosts) is
//! applied on top of it by the guard.
//!
//! ```
//! use safe_fetch_for_rust_laravel::networks;
//!
//! assert!(networks::is_private("169.254.169.254"));
//! assert!(networks::is_private("::ffff:10.0.0.1"));
//! assert!(!networks::is_private("8.8.8.8"));
//! assert!(networks::is_blocked_hostname("api.localhost."));
//! ```

use std::net::{IpAddr, Ipv4Addr};

use crate::ranges;

/// Every blocked range, IPv4 and IPv6.
pub const BLOCKED: [&str; 26] = [
    "0.0.0.0/8",        // "this" network
    "10.0.0.0/8",       // private
    "100.64.0.0/10",    // carrier-grade NAT (Alibaba Cloud metadata at 100.100.100.200)
    "127.0.0.0/8",      // loopback
    "168.63.129.16/32", // Azure WireServer: public address space, reachable from every Azure VM and AKS node
    "169.254.0.0/16",   // link-local: AWS, GCP, Azure, OpenStack metadata at 169.254.169.254
    "172.16.0.0/12",    // private
    "192.0.0.0/24",     // IETF protocol assignments (Oracle Cloud metadata at 192.0.0.192)
    "192.0.2.0/24",     // documentation
    "192.88.99.0/24",   // 6to4 relay anycast
    "192.168.0.0/16",   // private
    "198.18.0.0/15",    // benchmarking
    "198.51.100.0/24",  // documentation
    "203.0.113.0/24",   // documentation
    "224.0.0.0/4",      // multicast
    "240.0.0.0/4",      // reserved, broadcast
    "64:ff9b:1::/48",   // NAT64, local use
    "100::/64",         // discard
    "2001::/23",        // IETF protocol assignments (Teredo included)
    "2001:db8::/32",    // documentation
    "3fff::/20",        // documentation (RFC 9637)
    "5f00::/16",        // SRv6 SIDs (RFC 9602)
    "fc00::/7",         // unique local (AWS metadata over IPv6 at fd00:ec2::254)
    "fe80::/10",        // link-local
    "fec0::/10",        // site-local
    "ff00::/8",         // multicast
];

/// IPv6 prefixes that carry an IPv4 address, and the byte it starts at. The first match decides.
pub const IPV4_EMBEDDING: [(&str, usize); 5] = [
    ("::ffff:0:0/96", 12),   // IPv4-mapped
    ("::/96", 12),           // IPv4-compatible, incl. :: and ::1
    ("64:ff9b::/96", 12),    // NAT64
    ("::ffff:0:0:0/96", 12), // IPv4-translated (RFC 2765)
    ("2002::/16", 2),        // 6to4: 2002:AABB:CCDD::/48 carries AA.BB.CC.DD
];

/// The cloud-metadata and credential endpoints. All are in [`BLOCKED`]; these are also never
/// exempted by a private host, only by an allowed range. Link-local is whole: providers keep
/// adding endpoints there (ECS task credentials at 169.254.170.2, EKS Pod Identity at
/// 169.254.170.23, Tencent at 169.254.0.23).
pub const METADATA: [&str; 6] = [
    "169.254.0.0/16",  // link-local: AWS, GCP, Azure, OpenStack (169.254.169.254), AWS ECS, AWS EKS, Tencent
    "fe80::/10",       // link-local
    "fd00:ec2::/32",   // AWS over IPv6: instance metadata (fd00:ec2::254), EKS Pod Identity (fd00:ec2::23)
    "100.100.100.200", // Alibaba Cloud
    "192.0.0.192",     // Oracle Cloud
    "168.63.129.16",   // Azure WireServer
];

/// Host names refused by spelling, before any lookup (a trailing dot stripped, any case).
pub const BLOCKED_HOSTNAMES: [&str; 1] = ["localhost"];

/// Host name endings refused by spelling (RFC 6761: every `*.localhost` is loopback).
pub const BLOCKED_HOSTNAME_SUFFIXES: [&str; 1] = [".localhost"];

/// Whether `address` is one no untrusted fetch may reach. Anything unparseable counts as one; an
/// IPv6 zone id (`fe80::1%eth0`) is ignored, the address judged without it.
pub fn is_private(address: &str) -> bool {
    let address = match address.find('%') {
        Some(zone) if address.contains(':') => &address[..zone],
        _ => address,
    };
    ranges::parse(address).is_none_or(is_private_address)
}

/// [`is_private`] for a parsed address.
pub(crate) fn is_private_address(address: IpAddr) -> bool {
    if let Some(carried) = carried_ipv4_of(address) {
        return is_private_address(IpAddr::V4(carried));
    }
    let bytes = ranges::octets(address);
    BLOCKED.iter().any(|range| ranges::bytes_in_range(&bytes, range))
}

/// Whether `address` (or the IPv4 address it carries) is a cloud-metadata endpoint ([`METADATA`]).
pub fn is_metadata(address: &str) -> bool {
    ranges::contains(&METADATA, address)
}

/// Whether a host name always means the machine itself (`localhost`, `*.localhost`).
pub fn is_blocked_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    BLOCKED_HOSTNAMES.contains(&host.as_str()) || BLOCKED_HOSTNAME_SUFFIXES.iter().any(|suffix| host.ends_with(suffix))
}

/// The IPv4 address an IPv6 address carries (mapped, compatible, NAT64, translated, 6to4); `None`
/// for an IPv4 address, one that carries none, or anything unparseable.
pub fn carried_ipv4(address: &str) -> Option<Ipv4Addr> {
    ranges::parse(address).and_then(carried_ipv4_of)
}

/// [`carried_ipv4`] for a parsed address.
pub(crate) fn carried_ipv4_of(address: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(v6) = address else {
        return None;
    };
    let bytes = v6.octets();
    IPV4_EMBEDDING
        .iter()
        .find(|(range, _)| ranges::bytes_in_range(&bytes, range))
        .map(|&(_, offset)| Ipv4Addr::new(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carried_addresses_are_read_from_every_prefix() {
        assert_eq!(carried_ipv4("::ffff:127.0.0.1"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(carried_ipv4("2002:7f00:1::"), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(carried_ipv4("64:ff9b::808:808"), Some(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(carried_ipv4("8.8.8.8"), None);
        assert_eq!(carried_ipv4("2606:4700::1111"), None);
        assert_eq!(carried_ipv4("nope"), None);
    }

    #[test]
    fn metadata_endpoints_are_known() {
        assert!(is_metadata("169.254.170.2"));
        assert!(is_metadata("::ffff:169.254.169.254"));
        assert!(is_metadata("fd00:ec2::254"));
        assert!(!is_metadata("10.0.0.1"));
    }

    #[test]
    fn zone_ids_are_ignored() {
        assert!(is_private("fe80::1%eth0"));
        assert!(is_private("1.1.1.1%x"));
    }
}
