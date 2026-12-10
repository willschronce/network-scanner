//! Putting the pieces together into a report people can read.
//!
//! By now we have three separate lists: what knocking on ports found
//! (`probe.rs`), what the system's ARP table says (`arp.rs`), and any device
//! names (`names.rs`). This file merges them into one entry per device, and
//! then prints that either as a readable summary or as JSON.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::net::Ipv4Addr;

use serde::Serialize;

use crate::arp::{MacAddr, Neighbor};
use crate::maker;
use crate::ports::{self, Concern};
use crate::probe::HostProbe;
use crate::subnet::Subnet;

/// One open port on one device, with what it usually means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenPort {
    pub port: u16,
    pub service: &'static str,
    pub note: &'static str,
    pub concern: Concern,
}

/// Everything we learned about one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Option<MacAddr>,
    /// The company that made the network hardware, like "Apple".
    pub maker: Option<String>,
    pub name: Option<String>,
    /// "this PC" or "router", when we know.
    pub role: Option<&'static str>,
    /// True if the device uses a made-up ("private") Wi-Fi address, which
    /// usually means a phone, tablet or laptop.
    pub private_mac: bool,
    pub open_ports: Vec<OpenPort>,
}

/// The whole result of one scan.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub target: String,
    pub adapter: Option<String>,
    pub my_ip: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub ports_checked: Vec<u16>,
    pub addresses_checked: usize,
    pub seconds: f64,
    pub devices: Vec<Device>,
}

/// What this computer knows about itself, used to label devices.
#[derive(Debug, Clone, Default)]
pub struct SelfInfo {
    pub my_ip: Option<Ipv4Addr>,
    pub my_mac: Option<MacAddr>,
    pub gateway: Option<Ipv4Addr>,
}

/// Merges the three lists into one entry per device, sorted by address.
///
/// An address counts as a device if any port answered, or if the ARP table
/// has it (a device that ignores every port still answers ARP), or if it's
/// this PC. ARP entries outside the scanned range are left out.
pub fn build_devices(
    target: &Subnet,
    probes: &[HostProbe],
    neighbors: &[Neighbor],
    names: &HashMap<Ipv4Addr, String>,
    me: &SelfInfo,
) -> Vec<Device> {
    let mut devices: BTreeMap<u32, Device> = BTreeMap::new();
    let hosts: BTreeSet<Ipv4Addr> = target.hosts().into_iter().collect();

    for probe in probes
        .iter()
        .filter(|p| p.answered || Some(p.ip) == me.my_ip)
    {
        let device = entry(&mut devices, probe.ip);
        device.open_ports = probe
            .open_ports
            .iter()
            .map(|&port| {
                let known = ports::describe(port);
                OpenPort {
                    port,
                    service: known.name,
                    note: known.note,
                    concern: known.concern,
                }
            })
            .collect();
    }
    for n in neighbors.iter().filter(|n| hosts.contains(&n.ip)) {
        entry(&mut devices, n.ip).mac = Some(n.mac);
    }
    if let Some(ip) = me.my_ip.filter(|ip| hosts.contains(ip)) {
        let device = entry(&mut devices, ip);
        device.role = Some("this PC");
        device.mac = device.mac.or(me.my_mac);
    }
    if let Some(ip) = me.gateway.filter(|ip| hosts.contains(ip)) {
        entry(&mut devices, ip).role = Some("router");
    }

    for device in devices.values_mut() {
        device.name = names.get(&device.ip).cloned();
        device.private_mac = device.mac.is_some_and(|m| m.is_randomized());
        device.maker = device.mac.and_then(maker::lookup);
    }
    devices.into_values().collect()
}

/// Finds the entry for `ip`, making an empty one first if it's new.
/// Devices are keyed by their address as a number so they sort in order.
fn entry(devices: &mut BTreeMap<u32, Device>, ip: Ipv4Addr) -> &mut Device {
    devices.entry(u32::from(ip)).or_insert_with(|| Device {
        ip,
        mac: None,
        maker: None,
        name: None,
        role: None,
        private_mac: false,
        open_ports: Vec::new(),
    })
}

/// Every open port marked [`Concern::Caution`], with the device it's on.
pub fn things_worth_a_look(devices: &[Device]) -> Vec<(&Device, &OpenPort)> {
    devices
        .iter()
        .flat_map(|d| d.open_ports.iter().map(move |p| (d, p)))
        .filter(|(_, p)| p.concern == Concern::Caution)
        .collect()
}

/// The readable summary printed after a scan.
pub fn render_text(report: &ScanReport) -> String {
    let mut out = String::new();
    // `writeln!` into a String can't fail, so the results are ignored.
    let _ = writeln!(out, "Network scan of {}", report.target);
    if let (Some(adapter), Some(ip)) = (&report.adapter, report.my_ip) {
        let _ = writeln!(out, "From this PC ({ip}) on \"{adapter}\"");
    }
    let _ = writeln!(
        out,
        "Checked {} addresses on {} ports in {:.1} seconds.\n",
        report.addresses_checked,
        report.ports_checked.len(),
        report.seconds
    );

    let count = report.devices.len();
    let _ = writeln!(
        out,
        "Found {count} device{}:\n",
        if count == 1 { "" } else { "s" }
    );
    for d in &report.devices {
        let label = match (d.role, &d.name) {
            (Some(role), Some(name)) => format!("{role} ({name})"),
            (Some(role), None) => role.to_string(),
            (None, Some(name)) => name.clone(),
            (None, None) => "unknown device".to_string(),
        };
        let mac = d.mac.map(|m| m.to_string()).unwrap_or_default();
        let made_by = d.maker.as_deref().unwrap_or("");
        let line = format!(
            "  {:<15}  {:<26}  {:<24}  {}",
            d.ip.to_string(),
            label,
            made_by,
            mac
        );
        let _ = writeln!(out, "{}", line.trim_end());
        if d.private_mac {
            let _ = writeln!(
                out,
                "  {:<15}  uses a private Wi-Fi address, so probably a phone, tablet or laptop",
                ""
            );
        }
        let ports = if d.open_ports.is_empty() {
            "no open ports found".to_string()
        } else {
            let list: Vec<String> = d
                .open_ports
                .iter()
                .map(|p| format!("{} {}", p.port, p.service))
                .collect();
            format!("open: {}", list.join(", "))
        };
        let _ = writeln!(out, "  {:<15}  {ports}\n", "");
    }

    let look = things_worth_a_look(&report.devices);
    if look.is_empty() {
        let _ = writeln!(out, "Nothing flagged as worth a look.");
    } else {
        let _ = writeln!(out, "Worth a look ({}):", look.len());
        for (d, p) in look {
            let _ = writeln!(
                out,
                "  ! {} port {} ({}): {}",
                d.ip, p.port, p.service, p.note
            );
        }
    }

    // A short glossary of every kind of open port we saw.
    let mut seen: BTreeMap<u16, &OpenPort> = BTreeMap::new();
    for p in report.devices.iter().flat_map(|d| &d.open_ports) {
        seen.entry(p.port).or_insert(p);
    }
    if !seen.is_empty() {
        let _ = writeln!(out, "\nWhat the open ports mean:");
        for p in seen.values() {
            let _ = writeln!(out, "  {:>5} {:<12} {}", p.port, p.service, p.note);
        }
    }

    let _ = writeln!(
        out,
        "\nA port missing from this list means nothing answered on it during the scan. \
         It doesn't prove a device is safe."
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn mac(text: &str) -> MacAddr {
        MacAddr::parse(text).unwrap()
    }

    fn sample() -> Vec<Device> {
        let target: Subnet = "192.168.1.0/24".parse().unwrap();
        let probes = vec![
            HostProbe {
                ip: ip("192.168.1.1"),
                open_ports: vec![53, 80],
                answered: true,
            },
            HostProbe {
                ip: ip("192.168.1.23"),
                open_ports: vec![445],
                answered: true,
            },
            HostProbe {
                ip: ip("192.168.1.50"),
                open_ports: vec![23],
                answered: true,
            },
            // Silent on every port, but the ARP table knows it.
            HostProbe {
                ip: ip("192.168.1.40"),
                open_ports: vec![],
                answered: false,
            },
            // Silent and unknown to ARP: not a device.
            HostProbe {
                ip: ip("192.168.1.99"),
                open_ports: vec![],
                answered: false,
            },
        ];
        let neighbors = vec![
            Neighbor {
                ip: ip("192.168.1.1"),
                mac: mac("a4:2b:b0:11:22:33"),
            },
            Neighbor {
                ip: ip("192.168.1.40"),
                mac: mac("3a:1f:00:aa:bb:cc"),
            },
            // A factory address from one of Apple's blocks.
            Neighbor {
                ip: ip("192.168.1.50"),
                mac: mac("00:03:93:01:02:03"),
            },
            // Outside the scanned range: left out.
            Neighbor {
                ip: ip("10.0.0.5"),
                mac: mac("00:11:22:33:44:55"),
            },
        ];
        let names = HashMap::from([(ip("192.168.1.40"), "My-iPhone".to_string())]);
        let me = SelfInfo {
            my_ip: Some(ip("192.168.1.23")),
            my_mac: Some(mac("10:20:30:40:50:60")),
            gateway: Some(ip("192.168.1.1")),
        };
        build_devices(&target, &probes, &neighbors, &names, &me)
    }

    #[test]
    fn devices_are_merged_from_ports_arp_and_names() {
        let devices = sample();
        let ips: Vec<String> = devices.iter().map(|d| d.ip.to_string()).collect();
        assert_eq!(
            ips,
            [
                "192.168.1.1",
                "192.168.1.23",
                "192.168.1.40",
                "192.168.1.50"
            ]
        );

        assert_eq!(devices[0].role, Some("router"));
        assert_eq!(devices[1].role, Some("this PC"));
        assert_eq!(devices[1].mac, Some(mac("10:20:30:40:50:60")));
        assert_eq!(devices[2].name.as_deref(), Some("My-iPhone"));
        assert!(devices[2].private_mac);
        assert_eq!(devices[2].maker, None, "private addresses have no maker");
        assert_eq!(devices[3].maker.as_deref(), Some("Apple"));
        assert!(devices[2].open_ports.is_empty());
    }

    #[test]
    fn telnet_is_flagged_but_dns_is_not() {
        let devices = sample();
        let look = things_worth_a_look(&devices);
        assert_eq!(look.len(), 1);
        assert_eq!(look[0].0.ip, ip("192.168.1.50"));
        assert_eq!(look[0].1.port, 23);
    }

    #[test]
    fn the_text_report_mentions_everything_important() {
        let report = ScanReport {
            target: "192.168.1.0/24".into(),
            adapter: Some("Wi-Fi".into()),
            my_ip: Some(ip("192.168.1.23")),
            gateway: Some(ip("192.168.1.1")),
            ports_checked: vec![23, 53, 80, 445],
            addresses_checked: 254,
            seconds: 3.2,
            devices: sample(),
        };
        let text = render_text(&report);
        assert!(text.contains("Found 4 devices"));
        assert!(text.contains("router"));
        assert!(text.contains("My-iPhone"));
        assert!(text.contains("private Wi-Fi address"));
        assert!(text.contains("! 192.168.1.50 port 23 (Telnet)"));
        assert!(text.contains("What the open ports mean"));
        assert!(text.contains("Apple"));
    }

    #[test]
    fn the_json_report_is_valid_json() {
        let report = ScanReport {
            target: "192.168.1.0/24".into(),
            adapter: None,
            my_ip: None,
            gateway: None,
            ports_checked: vec![80],
            addresses_checked: 254,
            seconds: 1.0,
            devices: sample(),
        };
        let json: serde_json::Value = serde_json::to_value(&report).unwrap();
        assert_eq!(json["devices"][0]["ip"], "192.168.1.1");
        assert_eq!(json["devices"][0]["mac"], "a4:2b:b0:11:22:33");
        assert_eq!(json["devices"][3]["open_ports"][0]["concern"], "caution");
    }
}
