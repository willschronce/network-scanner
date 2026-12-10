//! Putting the pieces together into a report people can read.
//!
//! By now we have three separate lists: what knocking on ports found
//! (`probe.rs`), what the system's ARP table says (`arp.rs`), and any device
//! names (`names.rs`). This file merges them into one entry per device, and
//! then prints that, with any findings (`findings.rs`), either as a readable
//! summary or as JSON.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::net::Ipv4Addr;

use serde::Serialize;

use crate::arp::{MacAddr, Neighbor};
use crate::findings::{self, Finding, Severity};
use crate::history::Comparison;
use crate::kind::{self, DeviceKind};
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
    /// A best guess at what the device is (see `kind.rs`).
    pub kind: DeviceKind,
    /// The name you gave this device with `netscan label`, if any.
    pub nickname: Option<String>,
}

impl Device {
    /// A device we know only the address of so far.
    pub fn new(ip: Ipv4Addr) -> Device {
        Device {
            ip,
            mac: None,
            maker: None,
            name: None,
            role: None,
            private_mac: false,
            open_ports: Vec::new(),
            kind: DeviceKind::Unknown,
            nickname: None,
        }
    }

    /// The best name to show for this device: your own name for it, then
    /// the name it gave the network, then what it probably is.
    pub fn display_name(&self) -> String {
        if let Some(nickname) = &self.nickname {
            return nickname.clone();
        }
        match (self.role, &self.name) {
            (Some(role), Some(name)) => format!("{role} ({name})"),
            (Some(role), None) => role.to_string(),
            (None, Some(name)) => name.clone(),
            (None, None) => match self.kind {
                DeviceKind::Unknown => "unknown device".to_string(),
                kind => format!("{} (guess)", kind.label().to_lowercase()),
            },
        }
    }
}

/// Fills in each device's type. Run again after names or nicknames change.
pub fn classify(devices: &mut [Device]) {
    for device in devices {
        device.kind = kind::guess(device);
    }
}

/// The whole result of one scan.
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    /// The netscan version that made the report.
    pub version: &'static str,
    /// When the scan finished, in seconds since 1970.
    pub scanned_at: u64,
    pub target: String,
    pub adapter: Option<String>,
    pub my_ip: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub ports_checked: Vec<u16>,
    pub addresses_checked: usize,
    pub seconds: f64,
    pub devices: Vec<Device>,
    /// Anything suspicious, most serious first.
    pub findings: Vec<Finding>,
    /// How this scan compares with earlier ones, unless history is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub history: Option<Comparison>,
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
    let mut devices: Vec<Device> = devices.into_values().collect();
    classify(&mut devices);
    devices
}

/// Finds the entry for `ip`, making an empty one first if it's new.
/// Devices are keyed by their address as a number so they sort in order.
fn entry(devices: &mut BTreeMap<u32, Device>, ip: Ipv4Addr) -> &mut Device {
    devices
        .entry(u32::from(ip))
        .or_insert_with(|| Device::new(ip))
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
        let label = d.display_name();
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
        let already_said = d.private_mac && d.kind == DeviceKind::PhoneOrTablet;
        if !already_said
            && !matches!(
                d.kind,
                DeviceKind::Router | DeviceKind::ThisPc | DeviceKind::Unknown
            )
        {
            let _ = writeln!(
                out,
                "  {:<15}  probably a {}",
                "",
                d.kind.label().to_lowercase()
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

    if let Some(history) = &report.history {
        render_history(&mut out, history);
    }
    render_findings(&mut out, &report.findings);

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

/// The short summary shown in the console after a scan, when the full
/// report goes to the results page: the counts, the most serious findings
/// and what changed.
pub fn render_summary(report: &ScanReport) -> String {
    const SHOWN: usize = 5;
    let mut out = String::new();
    let count = report.devices.len();
    let _ = writeln!(
        out,
        "Found {count} device{} on {} in {:.1} seconds.",
        if count == 1 { "" } else { "s" },
        report.target,
        report.seconds
    );
    if report.findings.is_empty() {
        let _ = writeln!(
            out,
            "Findings: none. Nothing in this scan looks suspicious."
        );
    } else {
        let _ = writeln!(
            out,
            "Findings: {} high, {} medium, {} low",
            findings::count(&report.findings, Severity::High),
            findings::count(&report.findings, Severity::Medium),
            findings::count(&report.findings, Severity::Low)
        );
        for f in report.findings.iter().take(SHOWN) {
            let _ = writeln!(
                out,
                "  {:<6}  {:<15}  {}",
                f.severity.label(),
                f.ip.to_string(),
                f.title
            );
        }
        if report.findings.len() > SHOWN {
            let _ = writeln!(
                out,
                "  ...and {} more in the report.",
                report.findings.len() - SHOWN
            );
        }
    }
    if let Some(h) = &report.history {
        if h.first_scan && h.remembered == 0 {
            let _ = writeln!(
                out,
                "Memory: no hardware addresses were found, so no devices could be remembered."
            );
        } else if h.first_scan {
            let _ = writeln!(
                out,
                "Memory: first scan of this network, {} device{} remembered.",
                h.remembered,
                if h.remembered == 1 { "" } else { "s" }
            );
        } else if h.anything_changed() {
            let _ = writeln!(
                out,
                "Changes since the last scan: {} new, {} gone, {} moved, {} ports opened, {} closed.",
                h.new_devices.len(),
                h.gone.len(),
                h.moved.len(),
                h.opened.len(),
                h.closed.len()
            );
        } else {
            let _ = writeln!(out, "Changes since the last scan: none.");
        }
    }
    out
}

/// One line on how this scan compares with the remembered devices.
fn render_history(out: &mut String, history: &Comparison) {
    if history.first_scan {
        let n = history.remembered;
        let _ = writeln!(
            out,
            "First scan of this network: remembered {n} device{}. \
             Later scans will flag any device that's new.\n",
            if n == 1 { "" } else { "s" }
        );
    } else {
        let new = history.new_devices.len();
        let _ = writeln!(
            out,
            "Compared with {} device{} remembered from earlier scans: {new} new.\n",
            history.known_before,
            if history.known_before == 1 { "" } else { "s" }
        );
    }
}

/// The findings section: a one-line count, then each finding with what we
/// saw and what to do, wrapped to fit a normal console window.
fn render_findings(out: &mut String, list: &[Finding]) {
    if list.is_empty() {
        let _ = writeln!(
            out,
            "Findings: none. Nothing in this scan looks suspicious."
        );
        return;
    }
    let _ = writeln!(
        out,
        "Findings: {} high, {} medium, {} low\n",
        findings::count(list, Severity::High),
        findings::count(list, Severity::Medium),
        findings::count(list, Severity::Low)
    );
    for (i, f) in list.iter().enumerate() {
        if i > 0 {
            let _ = writeln!(out);
        }
        let _ = writeln!(
            out,
            "  {:<6}  {:<15}  {}",
            f.severity.label(),
            f.ip.to_string(),
            f.title
        );
        let indent = " ".repeat(10);
        for line in wrap(&f.detail, 70) {
            let _ = writeln!(out, "{indent}{line}");
        }
        for line in wrap(&format!("What to do: {}", f.advice), 70) {
            let _ = writeln!(out, "{indent}{line}");
        }
    }
}

/// Breaks text into lines of at most `width` characters, at spaces.
/// A single word longer than `width` gets a line to itself.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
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
    fn long_text_wraps_at_spaces() {
        let lines = wrap("one two three four five", 9);
        assert_eq!(lines, ["one two", "three", "four five"]);
        assert_eq!(wrap("", 10), Vec::<String>::new());
    }

    #[test]
    fn the_text_report_mentions_everything_important() {
        let report = ScanReport {
            version: "0.0.0-test",
            scanned_at: 1_765_000_000,
            target: "192.168.1.0/24".into(),
            adapter: Some("Wi-Fi".into()),
            my_ip: Some(ip("192.168.1.23")),
            gateway: Some(ip("192.168.1.1")),
            ports_checked: vec![23, 53, 80, 445],
            addresses_checked: 254,
            seconds: 3.2,
            findings: findings::analyze(&sample()),
            history: Some(Comparison {
                first_scan: false,
                known_before: 3,
                remembered: 4,
                new_devices: vec![ip("192.168.1.40")],
                previous_scan: Some(1_764_900_000),
                gone: vec![],
                moved: vec![],
                opened: vec![],
                closed: vec![],
            }),
            devices: sample(),
        };
        let text = render_text(&report);
        assert!(text.contains("Found 4 devices"));
        assert!(text.contains("router"));
        assert!(text.contains("My-iPhone"));
        assert!(text.contains("private Wi-Fi address"));
        assert!(text.contains("Findings: 1 high, 0 medium, 0 low"));
        assert!(text.contains("HIGH    192.168.1.50     Telnet is open (port 23)"));
        assert!(text.contains("What to do: Turn Telnet off"));
        assert!(text.contains("What the open ports mean"));
        assert!(text.contains("Apple"));
        assert!(text.contains("Compared with 3 devices remembered from earlier scans: 1 new."));
    }

    #[test]
    fn the_json_report_is_valid_json() {
        let report = ScanReport {
            version: "0.0.0-test",
            scanned_at: 1_765_000_000,
            target: "192.168.1.0/24".into(),
            adapter: None,
            my_ip: None,
            gateway: None,
            ports_checked: vec![80],
            addresses_checked: 254,
            seconds: 1.0,
            findings: findings::analyze(&sample()),
            history: None,
            devices: sample(),
        };
        let json: serde_json::Value = serde_json::to_value(&report).unwrap();
        assert_eq!(json["devices"][0]["ip"], "192.168.1.1");
        assert_eq!(json["devices"][0]["mac"], "a4:2b:b0:11:22:33");
        assert_eq!(json["devices"][3]["open_ports"][0]["concern"], "caution");
        assert_eq!(json["findings"][0]["severity"], "high");
        assert_eq!(json["findings"][0]["ip"], "192.168.1.50");
    }
}
