//! Findings: the short list of things on the network that look suspicious.
//!
//! The device list answers "what's here?". This file answers the question
//! people actually care about: "is anything here that shouldn't be?". It
//! looks over the finished device list for a few warning signs and explains
//! each one, with what to do about it.
//!
//! The checks, from most to least serious:
//!
//! - **Something answering as the router.** If a second device uses the
//!   router's hardware (MAC) address, it may be quietly passing everyone's
//!   traffic through itself. This trick is called ARP spoofing.
//! - **Risky services.** Open ports whose programs send passwords in plain
//!   text or are favourite targets for attacks, like Telnet or Remote Desktop.
//! - **A device new since the last scan** (see `history.rs`).
//! - **One hardware address on several devices**, which Wi-Fi extenders
//!   cause harmlessly but can also mean a device is claiming other addresses.
//! - **A hardware address no maker owns**, which may be made up.
//!
//! None of these prove an attack. They're the things a careful person would
//! want to check by hand, so each finding says what's normal and what isn't.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::Serialize;

use crate::arp::MacAddr;
use crate::ports::Concern;
use crate::report::Device;

/// How urgent a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing; often harmless.
    Low,
    /// Worth checking soon.
    Medium,
    /// Worth checking now.
    High,
}

impl Severity {
    /// The label printed in the report, padded so the columns line up.
    pub fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }
}

/// One suspicious thing, explained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// The device it's about.
    pub ip: Ipv4Addr,
    /// A few words, like "Telnet is open (port 23)".
    pub title: String,
    /// What we saw and why it matters.
    pub detail: String,
    /// What the person can do about it.
    pub advice: String,
}

/// Runs every check that needs only the device list, most serious first.
///
/// New-device findings need the saved history, so they're added separately
/// with [`new_devices`].
pub fn analyze(devices: &[Device]) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(router_impersonation(devices));
    findings.extend(risky_services(devices));
    findings.extend(shared_addresses(devices));
    findings.extend(unregistered_addresses(devices));
    sort(&mut findings);
    findings
}

/// Puts the most serious findings first, then orders by device address.
pub fn sort(findings: &mut [Finding]) {
    findings.sort_by_key(|f| (Reverse(f.severity), u32::from(f.ip)));
}

/// Counts findings at each level, for the summary line.
pub fn count(findings: &[Finding], severity: Severity) -> usize {
    findings.iter().filter(|f| f.severity == severity).count()
}

/// A MAC address worth comparing: a real, single-device address.
fn usable(mac: Option<MacAddr>) -> Option<MacAddr> {
    mac.filter(|m| !m.is_zero() && !m.is_group())
}

/// The router's hardware address, if we know which device is the router.
fn router_mac(devices: &[Device]) -> Option<MacAddr> {
    devices
        .iter()
        .find(|d| d.role == Some("router"))
        .and_then(|d| usable(d.mac))
}

/// Any other device using the router's hardware address.
fn router_impersonation(devices: &[Device]) -> Vec<Finding> {
    let Some(router) = router_mac(devices) else {
        return Vec::new();
    };
    devices
        .iter()
        .filter(|d| d.role != Some("router") && d.mac == Some(router))
        .map(|d| Finding {
            severity: Severity::High,
            ip: d.ip,
            title: "Answering as your router".into(),
            detail: format!(
                "This address uses the same hardware address as your router ({router}). \
                 That is the classic sign of ARP spoofing, where a device quietly passes \
                 everyone's traffic through itself so it can read or change it. Some Wi-Fi \
                 extenders and mesh systems do this harmlessly."
            ),
            advice: "If you don't use a Wi-Fi extender or mesh system, disconnect devices you \
                     don't recognize, restart your router and scan again. If it comes back, \
                     change your Wi-Fi password."
                .into(),
        })
        .collect()
}

/// Every open port the port table marks as worth a second look.
fn risky_services(devices: &[Device]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for device in devices {
        for port in device
            .open_ports
            .iter()
            .filter(|p| p.concern == Concern::Caution)
        {
            // Telnet hands out a full login with no encryption at all, so it
            // ranks above the other risky services.
            let severity = if port.port == 23 {
                Severity::High
            } else {
                Severity::Medium
            };
            findings.push(Finding {
                severity,
                ip: device.ip,
                title: format!("{} is open (port {})", port.service, port.port),
                detail: port.note.to_string(),
                advice: advice_for_port(port.port).to_string(),
            });
        }
    }
    findings
}

/// What to do about a risky open port.
fn advice_for_port(port: u16) -> &'static str {
    match port {
        23 => {
            "Turn Telnet off in the device's settings and update its firmware. If it can't \
             be turned off, consider replacing the device."
        }
        3389 => {
            "If you don't use Remote Desktop on this computer, turn it off in Settings, then \
             System, then Remote Desktop."
        }
        554 => "Make sure the camera requires a password, and change it from the factory default.",
        _ => {
            "If you don't use this service, turn it off in the device's settings. If you do, \
             make sure it has a strong password."
        }
    }
}

/// Hardware addresses claimed by more than one device (other than the
/// router's, which `router_impersonation` already covers).
fn shared_addresses(devices: &[Device]) -> Vec<Finding> {
    let router = router_mac(devices);
    let mut by_mac: BTreeMap<MacAddr, Vec<Ipv4Addr>> = BTreeMap::new();
    for device in devices {
        if let Some(mac) = usable(device.mac).filter(|m| Some(*m) != router) {
            by_mac.entry(mac).or_default().push(device.ip);
        }
    }
    by_mac
        .into_iter()
        .filter(|(_, ips)| ips.len() > 1)
        .map(|(mac, ips)| {
            let list: Vec<String> = ips.iter().map(Ipv4Addr::to_string).collect();
            Finding {
                severity: Severity::Low,
                ip: ips[0],
                title: format!("One hardware address on {} devices", ips.len()),
                detail: format!(
                    "{} all use the hardware address {mac}. Wi-Fi extenders and some virtual \
                     machines cause this harmlessly, but it can also mean one device is \
                     claiming addresses that belong to others.",
                    list.join(", ")
                ),
                advice: "If you use a Wi-Fi extender, this is expected. Otherwise, check which \
                         device owns this hardware address."
                    .into(),
            }
        })
        .collect()
}

/// Factory-style hardware addresses that no company in the IEEE registry
/// owns. Private (randomized) addresses are skipped: phones make those up on
/// purpose, and say so in the address itself.
fn unregistered_addresses(devices: &[Device]) -> Vec<Finding> {
    devices
        .iter()
        .filter(|d| d.role != Some("this PC") && d.maker.is_none())
        .filter_map(|d| usable(d.mac).filter(|m| !m.is_randomized()).map(|m| (d, m)))
        .map(|(d, mac)| Finding {
            severity: Severity::Low,
            ip: d.ip,
            title: "Hardware address not registered to any maker".into(),
            detail: format!(
                "The first half of {mac} isn't in the IEEE registry of manufacturers, so the \
                 address may be made up. Virtual machines and some low-cost devices also do this."
            ),
            advice: "If you don't recognize this device, look for it in your router's list of \
                     connected devices."
                .into(),
        })
        .collect()
}

/// One finding for each device that wasn't on the network at the last scan.
pub fn new_devices(devices: &[Device], new_ips: &[Ipv4Addr]) -> Vec<Finding> {
    devices
        .iter()
        .filter(|d| new_ips.contains(&d.ip))
        .map(|d| {
            let who = match (&d.name, &d.maker) {
                (Some(name), _) => format!("\"{name}\""),
                (None, Some(maker)) => format!("a device made by {maker}"),
                (None, None) => "a device with no name or known maker".into(),
            };
            Finding {
                severity: Severity::Medium,
                ip: d.ip,
                title: "New since your last scan".into(),
                detail: format!("This is {who}, and it wasn't here the last time you scanned."),
                advice: "If you recognize it, there's nothing to do; it'll be remembered from now \
                         on. If not, check your router's list of connected devices and consider \
                         changing your Wi-Fi password."
                    .into(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::OpenPort;

    fn device(ip: &str, mac: Option<&str>) -> Device {
        let mac = mac.map(|m| MacAddr::parse(m).unwrap());
        Device {
            ip: ip.parse().unwrap(),
            mac,
            maker: mac.and_then(crate::maker::lookup),
            name: None,
            role: None,
            private_mac: mac.is_some_and(|m| m.is_randomized()),
            open_ports: Vec::new(),
        }
    }

    fn router(ip: &str, mac: &str) -> Device {
        Device {
            role: Some("router"),
            ..device(ip, Some(mac))
        }
    }

    fn with_port(mut d: Device, port: u16) -> Device {
        let known = crate::ports::describe(port);
        d.open_ports.push(OpenPort {
            port,
            service: known.name,
            note: known.note,
            concern: known.concern,
        });
        d
    }

    const APPLE: &str = "00:03:93:01:02:03";
    const APPLE_2: &str = "00:03:93:0a:0b:0c";

    #[test]
    fn a_quiet_network_has_no_findings() {
        let devices = vec![
            router("192.168.1.1", APPLE),
            with_port(device("192.168.1.20", Some(APPLE_2)), 443),
            device("192.168.1.30", Some("3a:1f:00:aa:bb:cc")), // a phone's private address
            device("192.168.1.40", None),
        ];
        assert_eq!(analyze(&devices), Vec::new());
    }

    #[test]
    fn a_device_copying_the_routers_address_is_high() {
        let devices = vec![
            router("192.168.1.1", APPLE),
            device("192.168.1.66", Some(APPLE)),
        ];
        let findings = analyze(&devices);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].ip.to_string(), "192.168.1.66");
        assert!(findings[0].title.contains("router"));
    }

    #[test]
    fn telnet_is_high_and_rdp_is_medium() {
        let devices = vec![
            with_port(device("192.168.1.50", Some(APPLE)), 23),
            with_port(device("192.168.1.60", Some(APPLE_2)), 3389),
        ];
        let findings = analyze(&devices);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].title, "Telnet is open (port 23)");
        assert_eq!(findings[1].severity, Severity::Medium);
        assert!(findings[1].advice.contains("Remote Desktop"));
    }

    #[test]
    fn a_shared_hardware_address_is_low() {
        let devices = vec![
            device("192.168.1.10", Some(APPLE)),
            device("192.168.1.11", Some(APPLE)),
        ];
        let findings = analyze(&devices);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
        assert!(findings[0].detail.contains("192.168.1.10, 192.168.1.11"));
    }

    #[test]
    fn an_unregistered_factory_address_is_low_but_private_ones_are_not() {
        // 00:00:01 is assigned to Xerox, so pick a block the IEEE never assigned.
        let unassigned = "0c:ff:ff:12:34:56";
        assert_eq!(
            crate::maker::lookup(MacAddr::parse(unassigned).unwrap()),
            None
        );
        let devices = vec![
            device("192.168.1.70", Some(unassigned)),
            device("192.168.1.71", Some("3a:1f:00:aa:bb:cc")),
        ];
        let findings = analyze(&devices);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].ip.to_string(), "192.168.1.70");
        assert!(findings[0].title.contains("not registered"));
    }

    #[test]
    fn new_devices_are_described_by_name_or_maker() {
        let mut named = device("192.168.1.80", Some("3a:1f:00:aa:bb:cc"));
        named.name = Some("Guest-Laptop".into());
        let devices = vec![
            named,
            device("192.168.1.81", Some(APPLE)),
            device("192.168.1.82", None),
        ];
        let new_ips: Vec<Ipv4Addr> = vec![
            "192.168.1.80".parse().unwrap(),
            "192.168.1.81".parse().unwrap(),
        ];
        let findings = new_devices(&devices, &new_ips);
        assert_eq!(findings.len(), 2);
        assert!(findings[0].detail.contains("\"Guest-Laptop\""));
        assert!(findings[1].detail.contains("made by Apple"));
        assert!(findings.iter().all(|f| f.severity == Severity::Medium));
    }

    #[test]
    fn findings_sort_most_serious_first() {
        let mut findings = vec![
            Finding {
                severity: Severity::Low,
                ip: "192.168.1.2".parse().unwrap(),
                title: String::new(),
                detail: String::new(),
                advice: String::new(),
            },
            Finding {
                severity: Severity::High,
                ip: "192.168.1.9".parse().unwrap(),
                title: String::new(),
                detail: String::new(),
                advice: String::new(),
            },
        ];
        sort(&mut findings);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(count(&findings, Severity::Low), 1);
    }
}
