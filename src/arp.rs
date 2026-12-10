//! The ARP table: the operating system's own list of nearby devices.
//!
//! On a home network, devices find each other by hardware address (the *MAC
//! address*, six bytes like `a4:2b:b0:11:22:33` burned into each network
//! card). Before your PC can send anything to `192.168.1.40`, it shouts
//! "who has 192.168.1.40?" to the whole network, and the device with that
//! address answers with its MAC. This is ARP (Address Resolution Protocol).
//!
//! The useful part for us: a device answers ARP even when its firewall blocks
//! every port. So after we try to connect to every address, the operating
//! system's ARP table lists every device that's really there, including the
//! quiet ones. Reading that table needs no admin rights on Windows, macOS or
//! Linux.
//!
//! Each system prints the table a little differently, so instead of matching
//! exact layouts, the parser looks at each line for "something that is an IP
//! address" and "something that is a MAC address".

use std::fmt;
use std::net::Ipv4Addr;

/// A six-byte hardware address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// Reads `a4-2b-b0-11-22-33` (Windows) or `a4:2b:b0:11:22:33` (macOS,
    /// Linux). macOS drops leading zeros, writing `a4:2b:b0:1:2:3`, so each
    /// part may be one or two hex digits.
    pub fn parse(text: &str) -> Option<MacAddr> {
        let parts: Vec<&str> = text.split(['-', ':']).collect();
        if parts.len() != 6 {
            return None;
        }
        let mut bytes = [0u8; 6];
        for (byte, part) in bytes.iter_mut().zip(&parts) {
            if part.is_empty() || part.len() > 2 {
                return None;
            }
            *byte = u8::from_str_radix(part, 16).ok()?;
        }
        Some(MacAddr(bytes))
    }

    /// All zeros means "not found yet" in most ARP tables.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 6]
    }

    /// The lowest bit of the first byte marks group addresses (broadcast and
    /// multicast), which are not real devices.
    pub fn is_group(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// The second-lowest bit of the first byte marks a "locally administered"
    /// address: one made up by software instead of burned in at the factory.
    /// Phones and laptops use these as *private* or *random* Wi-Fi addresses
    /// so they're harder to track, so it's a good hint the device is a phone,
    /// tablet or laptop.
    pub fn is_randomized(&self) -> bool {
        self.0[0] & 0x02 != 0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl serde::Serialize for MacAddr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// One line of the ARP table: this IP address belongs to this MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbor {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
}

/// Pulls the real devices out of an ARP table's text, in any of the common
/// layouts. Lines without both an IP and a MAC (headings, "incomplete"
/// entries) are skipped, and so are all-zero and group MACs.
pub fn parse_table(text: &str) -> Vec<Neighbor> {
    let mut found = Vec::new();
    for line in text.lines() {
        let mut ip = None;
        let mut mac = None;
        for word in line.split_whitespace() {
            // macOS writes the address in brackets: "(192.168.1.1)".
            let word = word.trim_matches(|c| c == '(' || c == ')');
            if ip.is_none()
                && let Ok(addr) = word.parse::<Ipv4Addr>()
            {
                ip = Some(addr);
                continue;
            }
            if mac.is_none() {
                mac = MacAddr::parse(word);
            }
        }
        if let (Some(ip), Some(mac)) = (ip, mac)
            && !mac.is_zero()
            && !mac.is_group()
        {
            found.push(Neighbor { ip, mac });
        }
    }
    found
}

/// Asks this computer's operating system for its ARP table. If that fails
/// (for example, the `arp` command is missing), we return an empty list and
/// the scan still works, just without MAC addresses and quiet devices.
pub fn read_system_table() -> Vec<Neighbor> {
    parse_table(&system_table_text().unwrap_or_default())
}

#[cfg(target_os = "linux")]
fn system_table_text() -> Option<String> {
    // Linux keeps the table in a plain text file.
    std::fs::read_to_string("/proc/net/arp").ok()
}

#[cfg(not(target_os = "linux"))]
fn system_table_text() -> Option<String> {
    // Windows and macOS print it with the built-in `arp` command.
    // `-a` means "show all". On macOS `-n` skips slow name lookups; Windows
    // never looks names up here, and its `arp` doesn't accept `-n` this way.
    let args: &[&str] = if cfg!(windows) {
        &["-a"]
    } else {
        &["-a", "-n"]
    };
    let output = std::process::Command::new("arp").args(args).output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    #[test]
    fn reads_the_windows_layout() {
        let text = "
Interface: 192.168.1.23 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           a4-2b-b0-11-22-33     dynamic
  192.168.1.40          3a-1f-00-aa-bb-cc     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
";
        let found = parse_table(text);
        assert_eq!(found.len(), 2, "broadcast and multicast lines are skipped");
        assert_eq!(found[0].ip, ip("192.168.1.1"));
        assert_eq!(found[0].mac.to_string(), "a4:2b:b0:11:22:33");
        assert_eq!(found[1].ip, ip("192.168.1.40"));
    }

    #[test]
    fn reads_the_linux_layout_and_skips_incomplete_entries() {
        let text = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         a4:2b:b0:11:22:33     *        wlan0
192.168.1.77     0x1         0x0         00:00:00:00:00:00     *        wlan0
";
        let found = parse_table(text);
        assert_eq!(
            found,
            vec![Neighbor {
                ip: ip("192.168.1.1"),
                mac: MacAddr([0xa4, 0x2b, 0xb0, 0x11, 0x22, 0x33])
            }]
        );
    }

    #[test]
    fn reads_the_macos_layout_with_short_parts() {
        let text = "\
? (192.168.1.1) at a4:2b:b0:1:2:3 on en0 ifscope [ethernet]
? (192.168.1.9) at (incomplete) on en0 ifscope [ethernet]
";
        let found = parse_table(text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].mac.to_string(), "a4:2b:b0:01:02:03");
    }

    #[test]
    fn mac_addresses_are_parsed_strictly() {
        assert!(MacAddr::parse("a4-2b-b0-11-22-33").is_some());
        assert!(MacAddr::parse("a4:2b:b0:11:22").is_none());
        assert!(MacAddr::parse("a4:2b:b0:11:22:zz").is_none());
        assert!(MacAddr::parse("a4:2b:b0:11:22:333").is_none());
        assert!(MacAddr::parse("dynamic").is_none());
    }

    #[test]
    fn private_wifi_addresses_are_recognised() {
        // 0x3a = 0011 1010: the "locally administered" bit (0x02) is set.
        assert!(MacAddr::parse("3a:1f:00:aa:bb:cc").unwrap().is_randomized());
        // 0xa4 = 1010 0100: a factory address.
        assert!(!MacAddr::parse("a4:2b:b0:11:22:33").unwrap().is_randomized());
    }
}
