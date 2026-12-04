//! Address and CIDR arithmetic for the policy's allowed and blocked ranges, and the one place an
//! address is compared with another (PHP `Support\AddressRanges`).

use std::net::{IpAddr, Ipv4Addr};

use crate::networks;

/// The address `text` is, by the strict grammar (no octal, hex or short IPv4 forms, no zone id,
/// no brackets, no whitespace) — PHP's `FILTER_VALIDATE_IP`.
pub(crate) fn parse(text: &str) -> Option<IpAddr> {
    text.parse::<IpAddr>().ok()
}

/// An address's bytes: four for IPv4, sixteen for IPv6.
pub(crate) fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// Splits `entry` at its first `/`.
fn split(entry: &str) -> (&str, Option<&str>) {
    match entry.split_once('/') {
        Some((network, prefix)) => (network, Some(prefix)),
        None => (entry, None),
    }
}

/// Whether `entry` is an address or a well-formed `address/prefix` range.
pub(crate) fn is_valid(entry: &str) -> bool {
    let (network, prefix) = split(entry);
    let Some(address) = parse(network) else {
        return false;
    };
    let bits = octets(address).len() * 8;

    prefix.is_none_or(|prefix| {
        !prefix.is_empty()
            && prefix.len() <= 3
            && prefix.bytes().all(|byte| byte.is_ascii_digit())
            && prefix.parse::<usize>().is_ok_and(|prefix| prefix <= bits)
    })
}

/// `entry` as a range: an address on its own covers itself (`/32`, `/128`).
pub(crate) fn as_range(entry: &str) -> String {
    if entry.contains('/') {
        return entry.to_owned();
    }
    format!("{entry}/{}", if entry.contains(':') { 128 } else { 32 })
}

/// The prefix length of a valid entry (an address alone: 32 or 128).
pub(crate) fn prefix_length(entry: &str) -> u32 {
    split(&as_range(entry))
        .1
        .and_then(|prefix| prefix.parse().ok())
        .unwrap_or(0)
}

/// Whether the entry is an IPv6 one.
pub(crate) fn is_ipv6(entry: &str) -> bool {
    split(entry).0.contains(':')
}

/// A parsed range: its network's bytes and its prefix.
fn range(range: &str) -> Option<(Vec<u8>, u32)> {
    let (network, prefix) = split(range);
    let network = parse(network)?;
    let prefix = prefix?.parse().ok()?;
    Some((octets(network), prefix))
}

/// Whether `bytes` lies inside `range` (`network/prefix`); an address of the other family never does.
pub(crate) fn bytes_in_range(bytes: &[u8], range_text: &str) -> bool {
    let Some((network, bits)) = range(range_text) else {
        return false;
    };
    if network.len() != bytes.len() || bits as usize > bytes.len() * 8 {
        return false;
    }
    let whole = (bits / 8) as usize;
    if bytes[..whole] != network[..whole] {
        return false;
    }
    let rest = bits % 8;
    if rest == 0 {
        return true;
    }
    let mask = 0xFF_u8 << (8 - rest);
    bytes[whole] & mask == network[whole] & mask
}

/// How much of the IPv4 space a valid entry covers, as an IPv4 prefix length: an IPv4 entry its
/// own prefix; an IPv6 one inside a prefix that carries IPv4 the prefix of the IPv4 addresses it
/// carries (`::ffff:10.0.0.0/104` is `/8`); an IPv6 one that holds such a prefix whole 0. `None`
/// for an IPv6 entry that carries no IPv4 address.
pub(crate) fn ipv4_prefix_length(entry: &str) -> Option<u32> {
    let entry = as_range(entry);
    let (network, prefix) = split(&entry);
    let prefix: u32 = prefix?.parse().ok()?;

    if !is_ipv6(&entry) {
        return Some(prefix);
    }
    let bytes = octets(parse(network)?);

    for (carrier_range, offset) in networks::IPV4_EMBEDDING {
        let (carrier, carrier_prefix) = split(carrier_range);
        let carrier_prefix: u32 = carrier_prefix?.parse().ok()?;
        let carrier = octets(parse(carrier)?);

        if prefix <= carrier_prefix && bytes_in_range(&carrier, &format!("{network}/{prefix}")) {
            return Some(0);
        }
        if prefix > carrier_prefix && bytes_in_range(&bytes, carrier_range) {
            return Some(32.min(prefix - offset_bits(offset)));
        }
    }
    None
}

fn offset_bits(offset: usize) -> u32 {
    u32::try_from(offset * 8).unwrap_or(u32::MAX)
}

/// Whether a valid entry covers every IPv4 address: `0.0.0.0/0`, under any name.
pub(crate) fn covers_every_ipv4_address(entry: &str) -> bool {
    ipv4_prefix_length(entry) == Some(0)
}

/// Whether any of `ranges` covers `address`, or the IPv4 address it carries, so `127.0.0.1/32`
/// covers `::ffff:127.0.0.1`. An IPv6 range inside a prefix that carries IPv4 covers the IPv4
/// addresses it carries too, so `::ffff:8.8.8.0/120` covers `8.8.8.8`.
pub(crate) fn contains<S: AsRef<str>>(ranges: &[S], address: &str) -> bool {
    let Some(parsed) = parse(address) else {
        return false;
    };
    let mut candidates = vec![octets(parsed)];
    if let Some(carried) = networks::carried_ipv4_of(parsed) {
        candidates.push(carried.octets().to_vec());
    }

    ranges.iter().any(|range| {
        let range = as_range(range.as_ref());
        let carried = carried_ipv4_range(&range);
        candidates.iter().any(|candidate| {
            bytes_in_range(candidate, &range)
                || carried
                    .as_ref()
                    .is_some_and(|carried| bytes_in_range(candidate, carried))
        })
    })
}

/// The IPv4 range an IPv6 range inside a prefix that carries IPv4 stands for
/// (`::ffff:8.8.8.0/120` is `8.8.8.0/24`, `2002:808:800::/40` is `8.8.8.0/24`). `None` for an
/// IPv4 range, one outside every such prefix, and one that holds a prefix whole (`2002::/16`):
/// blocking 6to4 is not blocking every IPv4 address.
fn carried_ipv4_range(range_text: &str) -> Option<String> {
    let (network, prefix) = split(range_text);
    let prefix: u32 = prefix?.parse().ok()?;
    let IpAddr::V6(network) = parse(network)? else {
        return None;
    };
    let bytes = network.octets();

    for (carrier_range, offset) in networks::IPV4_EMBEDDING {
        let carrier_prefix: u32 = split(carrier_range).1?.parse().ok()?;
        if prefix > carrier_prefix && bytes_in_range(&bytes, carrier_range) {
            let carried = Ipv4Addr::new(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]);
            return Some(format!("{carried}/{}", 32.min(prefix - offset_bits(offset))));
        }
    }
    None
}

/// Whether two addresses are the same, compared as bytes: `::FFFF:7f00:1`, `::ffff:127.0.0.1` and
/// `127.0.0.1` are one address. Anything unparseable is the same as nothing.
pub(crate) fn same(a: &str, b: &str) -> bool {
    let a = comparable(a);
    a.is_some() && a == comparable(b)
}

/// The bytes an address is compared by: an IPv4-mapped IPv6 address as its IPv4 bytes.
fn comparable(address: &str) -> Option<Vec<u8>> {
    match parse(address)? {
        IpAddr::V6(v6) => Some(
            v6.to_ipv4_mapped()
                .map_or_else(|| v6.octets().to_vec(), |v4| v4.octets().to_vec()),
        ),
        v4 @ IpAddr::V4(_) => Some(octets(v4)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_validated_strictly() {
        assert!(is_valid("10.0.0.0/8"));
        assert!(is_valid("::1"));
        assert!(is_valid("2001:db8::/32"));
        assert!(!is_valid("10.0.0.0/33"));
        assert!(!is_valid("10.0.0.0/"));
        assert!(!is_valid("10.0.0.0/+8"));
        assert!(!is_valid("10.0.0.0/0008"));
        assert!(!is_valid("::/129"));
        assert!(!is_valid("010.0.0.0/8"));
        assert!(!is_valid("nope"));
    }

    #[test]
    fn ipv4_prefixes_are_read_through_ipv6_names() {
        assert_eq!(ipv4_prefix_length("10.0.0.0/8"), Some(8));
        assert_eq!(ipv4_prefix_length("::ffff:10.0.0.0/104"), Some(8));
        assert_eq!(ipv4_prefix_length("::ffff:0:0/96"), Some(0));
        assert_eq!(ipv4_prefix_length("::/0"), Some(0));
        assert_eq!(ipv4_prefix_length("2002:808:800::/40"), Some(24));
        assert_eq!(ipv4_prefix_length("2606:4700::/32"), None);
        assert!(covers_every_ipv4_address("::ffff:0.0.0.0/96"));
        assert!(!covers_every_ipv4_address("10.0.0.0/8"));
    }

    #[test]
    fn ranges_cover_carried_addresses() {
        assert!(contains(&["127.0.0.1/32"], "::ffff:127.0.0.1"));
        assert!(contains(&["::ffff:8.8.8.0/120"], "8.8.8.8"));
        assert!(contains(&["2002:808:800::/40"], "8.8.8.8"));
        assert!(!contains(&["2002::/16"], "8.8.8.8"));
        assert!(!contains(&["10.0.0.0/8"], "not an address"));
        assert!(contains(&["10.0.0.1"], "10.0.0.1"));
    }

    #[test]
    fn addresses_compare_as_bytes() {
        assert!(same("::FFFF:7f00:1", "127.0.0.1"));
        assert!(same("2001:DB8::1", "2001:db8:0::1"));
        assert!(!same("nope", "nope"));
        assert!(!same("10.0.0.1", "10.0.0.2"));
    }

    #[test]
    fn mismatched_families_are_never_in_range() {
        assert!(!bytes_in_range(&[10, 0, 0, 1], "::/0"));
        assert!(!bytes_in_range(&[10, 0, 0, 1], "bogus/8"));
        assert_eq!(prefix_length("10.0.0.1"), 32);
        assert_eq!(prefix_length("::1"), 128);
    }
}
