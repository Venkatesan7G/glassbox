//! The project DNS server (NET-3, NET-5).

pub mod names;
pub mod server;
pub mod split;
pub mod wire;

use std::net::Ipv4Addr;

/// Whether an address is one of the public Internet. An allowed name that
/// resolves to anything else is not passed on (DNS rebinding); the same ranges
/// are refused by the rules.
pub fn is_public(address: Ipv4Addr) -> bool {
    !crate::nft::reserved().iter().any(|n| n.contains(address))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nft::{parse_reserved, RESERVED};
    use crate::pool::Net;

    #[test]
    fn a_reserved_range_that_cannot_be_read_leaves_nothing_public() {
        // A3, FAIL-2
        let public = "1.1.1.1".parse().unwrap();
        assert!(!parse_reserved(&["10.0.0.0/8"])[0].contains(public));
        for bad in ["10.0.0/8", "10.0.0.0/33", ""] {
            let ranges = parse_reserved(&["10.0.0.0/8", bad]);
            assert!(ranges.iter().any(|n| n.contains(public)), "{bad:?}");
        }
    }

    #[test]
    fn machine_and_private_addresses_are_not_public() {
        for private in [
            "0.0.0.0",
            "10.213.0.1",
            "100.64.0.1",
            "127.0.0.53",
            "169.254.169.254",
            "172.31.255.255",
            "192.168.1.1",
            "224.0.0.251",
            "255.255.255.255",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in ["1.1.1.1", "93.184.216.34", "172.32.0.1", "100.128.0.1"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
        assert_eq!(
            RESERVED.iter().filter_map(|r| Net::parse(r)).count(),
            RESERVED.len()
        );
    }
}
