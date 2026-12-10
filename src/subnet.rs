//! Subnets: which addresses belong to "your network".
//!
//! An IPv4 address is just a 32-bit number written as four pieces, like
//! `192.168.1.23`. A *subnet* such as `192.168.1.0/24` means "every address
//! whose first 24 bits match 192.168.1". The number after the slash is the
//! *prefix length*: how many bits are fixed. The remaining bits are free, so a
//! /24 holds 2^8 = 256 addresses.
//!
//! Two addresses in every subnet are special and never belong to a device:
//! the first one (the *network address*, `192.168.1.0`) and the last one (the
//! *broadcast address*, `192.168.1.255`, which means "everyone at once").
//!
//! This file does that math with plain numbers, and also enforces the safety
//! rule of this tool: it only ever scans *private* addresses, the kind a home
//! router hands out, never addresses out on the public internet.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::error::ScanError;

/// The biggest scan we allow: 1024 addresses (a /22). A home network is
/// almost always 256 addresses (/24). Anything much bigger is probably a school
/// or office network, which is not yours to scan.
pub const MAX_HOSTS: u32 = 1024;

/// A block of IPv4 addresses, like `192.168.1.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    /// The first address of the block (all free bits set to zero).
    network: Ipv4Addr,
    /// How many leading bits are fixed (0 to 32).
    prefix_len: u8,
}

impl Subnet {
    /// Builds the subnet that `addr` belongs to. For example
    /// `Subnet::new(192.168.1.23, 24)` gives `192.168.1.0/24`.
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Subnet, ScanError> {
        if prefix_len > 32 {
            return Err(ScanError::BadTarget(format!(
                "/{prefix_len} is not a valid prefix length (it must be 0 to 32)"
            )));
        }
        let network = Ipv4Addr::from(u32::from(addr) & mask(prefix_len));
        Ok(Subnet {
            network,
            prefix_len,
        })
    }

    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// The last address in the block, used to talk to every device at once.
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !mask(self.prefix_len))
    }

    /// True if `addr` is inside this block.
    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & mask(self.prefix_len) == u32::from(self.network)
    }

    /// How many device addresses the block has (leaving out the network and
    /// broadcast addresses). A /24 has 254.
    pub fn host_count(&self) -> u64 {
        match self.prefix_len {
            32 => 1,
            31 => 2, // a /31 is a two-device link with no broadcast address
            p => (1u64 << (32 - p)) - 2,
        }
    }

    /// Every address a device could have in this block, in order.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let start = u32::from(self.network);
        let end = u32::from(self.broadcast());
        match self.prefix_len {
            32 => vec![self.network],
            31 => vec![Ipv4Addr::from(start), Ipv4Addr::from(end)],
            _ => (start + 1..end).map(Ipv4Addr::from).collect(),
        }
    }

    /// Checks the two safety rules: every address must be private, and the
    /// block must not be bigger than [`MAX_HOSTS`].
    pub fn check_safe_to_scan(&self) -> Result<(), ScanError> {
        if !is_private_block(self) {
            return Err(ScanError::NotPrivate(self.to_string()));
        }
        if self.host_count() > MAX_HOSTS as u64 {
            return Err(ScanError::TooBig {
                subnet: self.to_string(),
                hosts: self.host_count(),
            });
        }
        Ok(())
    }
}

/// Lets you write `"192.168.1.0/24".parse::<Subnet>()`. A plain address with
/// no slash, like `192.168.1.40`, means just that one device (/32).
impl FromStr for Subnet {
    type Err = ScanError;

    fn from_str(text: &str) -> Result<Subnet, ScanError> {
        let text = text.trim();
        let (addr_part, prefix_part) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: Ipv4Addr = addr_part.parse().map_err(|_| {
            ScanError::BadTarget(format!(
                "'{addr_part}' is not an IPv4 address (it should look like 192.168.1.0)"
            ))
        })?;
        let prefix_len = match prefix_part {
            None => 32,
            Some(p) => p.parse::<u8>().map_err(|_| {
                ScanError::BadTarget(format!("'/{p}' is not a valid prefix length"))
            })?,
        };
        Subnet::new(addr, prefix_len)
    }
}

/// Prints a subnet the usual way, like `192.168.1.0/24`.
impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// The bit pattern that keeps the first `prefix_len` bits of an address and
/// clears the rest. /24 gives 255.255.255.0.
fn mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

/// True if a single address is one that home and office networks use
/// internally and the public internet never routes:
/// 10.x.x.x, 172.16-31.x.x, 192.168.x.x (private) and 169.254.x.x
/// (link-local, what a device gives itself when no router answers).
pub fn is_private(addr: Ipv4Addr) -> bool {
    addr.is_private() || addr.is_link_local()
}

/// True only if the *whole* block is private. Checking the first and last
/// address is enough, because the private ranges are themselves blocks: if
/// both ends are inside the same private range, so is everything between.
fn is_private_block(subnet: &Subnet) -> bool {
    let first = subnet.network();
    let last = subnet.broadcast();
    let ranges = [
        Subnet::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        Subnet::new(Ipv4Addr::new(172, 16, 0, 0), 12),
        Subnet::new(Ipv4Addr::new(192, 168, 0, 0), 16),
        Subnet::new(Ipv4Addr::new(169, 254, 0, 0), 16),
    ];
    ranges
        .into_iter()
        .flatten()
        .any(|range| range.contains(first) && range.contains(last))
}

/// Picks what to scan given this PC's address and its network's prefix.
/// Home networks are /24, so normally this is just that network. If the
/// network is bigger (common on campus or office Wi-Fi), we only look at the
/// 256 addresses around this PC, and say so, instead of sweeping thousands.
pub fn default_scan_range(my_addr: Ipv4Addr, prefix_len: u8) -> (Subnet, bool) {
    let narrowed = prefix_len < 24;
    let prefix = if narrowed { 24 } else { prefix_len };
    // `new` only fails for prefixes over 32, which can't happen here.
    let subnet = Subnet::new(my_addr, prefix.min(32)).expect("prefix is between 24 and 32");
    (subnet, narrowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    #[test]
    fn a_home_network_has_254_device_addresses() {
        let s: Subnet = "192.168.1.77/24".parse().unwrap();
        assert_eq!(s.network(), ip("192.168.1.0"));
        assert_eq!(s.broadcast(), ip("192.168.1.255"));
        assert_eq!(s.host_count(), 254);
        let hosts = s.hosts();
        assert_eq!(hosts.len(), 254);
        assert_eq!(hosts[0], ip("192.168.1.1"));
        assert_eq!(hosts[253], ip("192.168.1.254"));
    }

    #[test]
    fn odd_prefixes_work_too() {
        let s: Subnet = "10.0.0.130/26".parse().unwrap();
        assert_eq!(s.to_string(), "10.0.0.128/26");
        assert_eq!(s.broadcast(), ip("10.0.0.191"));
        assert_eq!(s.host_count(), 62);
        assert!(s.contains(ip("10.0.0.190")));
        assert!(!s.contains(ip("10.0.0.192")));
    }

    #[test]
    fn a_single_address_means_one_device() {
        let s: Subnet = "192.168.1.40".parse().unwrap();
        assert_eq!(s.prefix_len(), 32);
        assert_eq!(s.hosts(), vec![ip("192.168.1.40")]);
    }

    #[test]
    fn nonsense_is_rejected_with_a_clear_message() {
        assert!("192.168.1".parse::<Subnet>().is_err());
        assert!("192.168.1.0/33".parse::<Subnet>().is_err());
        assert!("hello".parse::<Subnet>().is_err());
        assert!("192.168.1.0/abc".parse::<Subnet>().is_err());
    }

    #[test]
    fn private_networks_are_allowed() {
        for text in [
            "192.168.0.0/24",
            "10.1.2.0/24",
            "172.16.5.0/24",
            "169.254.3.0/24",
        ] {
            let s: Subnet = text.parse().unwrap();
            assert!(s.check_safe_to_scan().is_ok(), "{text} should be allowed");
        }
    }

    #[test]
    fn public_internet_addresses_are_refused() {
        for text in ["8.8.8.0/24", "1.1.1.1", "142.250.0.0/24"] {
            let s: Subnet = text.parse().unwrap();
            assert!(
                matches!(s.check_safe_to_scan(), Err(ScanError::NotPrivate(_))),
                "{text} should be refused"
            );
        }
    }

    #[test]
    fn a_block_that_spills_outside_a_private_range_is_refused() {
        // 172.0.0.0/8 includes the private 172.16-31 range but also public
        // addresses around it, so it must be refused.
        let s: Subnet = "172.0.0.0/8".parse().unwrap();
        assert!(matches!(
            s.check_safe_to_scan(),
            Err(ScanError::NotPrivate(_))
        ));
    }

    #[test]
    fn huge_scans_are_refused() {
        let s: Subnet = "10.0.0.0/16".parse().unwrap();
        assert!(matches!(
            s.check_safe_to_scan(),
            Err(ScanError::TooBig { .. })
        ));
        let ok: Subnet = "10.0.0.0/22".parse().unwrap();
        assert!(ok.check_safe_to_scan().is_ok());
    }

    #[test]
    fn big_networks_are_narrowed_to_the_256_addresses_around_this_pc() {
        let (s, narrowed) = default_scan_range(ip("10.20.30.40"), 16);
        assert!(narrowed);
        assert_eq!(s.to_string(), "10.20.30.0/24");

        let (s, narrowed) = default_scan_range(ip("192.168.1.23"), 24);
        assert!(!narrowed);
        assert_eq!(s.to_string(), "192.168.1.0/24");
    }
}
