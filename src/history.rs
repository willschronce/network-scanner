//! History: netscan's memory of your network.
//!
//! A single scan can't tell a neighbour's laptop from your own. But a device
//! that wasn't there yesterday is worth a look, so after each scan netscan
//! saves what it found in a small file on this computer: every device's
//! hardware (MAC) address, when it was first and last seen, its address and
//! open ports, and any name you gave it with `netscan label`. The next scan
//! compares against that to say what changed.
//!
//! The file lives in the usual place for app data:
//!
//! - Windows: `%LOCALAPPDATA%\netscan\known-devices.json`
//! - macOS: `~/Library/Application Support/netscan/known-devices.json`
//! - Linux: `~/.local/share/netscan/known-devices.json`
//!
//! Each network is remembered separately, keyed by the router's hardware
//! address, so a laptop that moves between home and a friend's house keeps
//! two lists. Nothing ever leaves this computer, and `--no-history` turns the
//! feature off. Deleting the file resets it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::arp::MacAddr;
use crate::report::Device;

/// The file's format version, so a future netscan can tell old files apart.
/// Version 2 added scan counts, open ports and your own names; version 1
/// files still load, with those fields empty.
const FORMAT_VERSION: u32 = 2;

/// Everything in the history file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    pub version: u32,
    /// One entry per network, keyed by [`network_key`].
    pub networks: BTreeMap<String, KnownNetwork>,
}

impl Default for History {
    fn default() -> Self {
        History {
            version: FORMAT_VERSION,
            networks: BTreeMap::new(),
        }
    }
}

/// The devices remembered for one network.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownNetwork {
    /// Keyed by hardware address, written like "a4:2b:b0:11:22:33".
    pub devices: BTreeMap<String, KnownDevice>,
    /// When this network was last scanned.
    #[serde(default)]
    pub last_scan: Option<u64>,
    /// How many times it has been scanned.
    #[serde(default)]
    pub scans: u32,
    /// The range and ports of the last scan. Changes are only worked out
    /// between scans that looked at the same things.
    #[serde(default)]
    pub last_target: Option<String>,
    #[serde(default)]
    pub ports_checked: Vec<u16>,
}

/// What we remember about one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownDevice {
    pub last_ip: Ipv4Addr,
    pub name: Option<String>,
    pub maker: Option<String>,
    /// Seconds since 1 January 1970, the usual way computers store a time.
    pub first_seen: u64,
    pub last_seen: u64,
    /// How many scans it has appeared in.
    #[serde(default)]
    pub times_seen: u32,
    /// The open ports found at the last scan that saw it.
    #[serde(default)]
    pub open_ports: Vec<u16>,
    /// The name you gave it with `netscan label`.
    #[serde(default)]
    pub nickname: Option<String>,
}

impl KnownDevice {
    /// The best name to show for a remembered device.
    pub fn display_name(&self) -> String {
        self.nickname
            .clone()
            .or_else(|| self.name.clone())
            .or_else(|| self.maker.as_ref().map(|m| format!("a {m} device")))
            .unwrap_or_else(|| "a device with no name".into())
    }
}

/// What comparing a scan with the history found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Comparison {
    /// True the first time this network is scanned: there's nothing to
    /// compare with yet, so nothing counts as new.
    pub first_scan: bool,
    /// How many devices were remembered before this scan.
    pub known_before: usize,
    /// How many devices are remembered after this scan.
    pub remembered: usize,
    /// Addresses of devices seen for the first time.
    pub new_devices: Vec<Ipv4Addr>,
    /// When the network was last scanned before this one.
    pub previous_scan: Option<u64>,
    /// Devices seen at the previous scan but not this one.
    pub gone: Vec<GoneDevice>,
    /// Devices that came back at a different address.
    pub moved: Vec<MovedDevice>,
    /// Ports that opened or closed since the previous scan.
    pub opened: Vec<PortChange>,
    pub closed: Vec<PortChange>,
}

impl Comparison {
    /// True if anything changed since the previous scan.
    pub fn anything_changed(&self) -> bool {
        !(self.new_devices.is_empty()
            && self.gone.is_empty()
            && self.moved.is_empty()
            && self.opened.is_empty()
            && self.closed.is_empty())
    }
}

/// A device that was here last time and isn't now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoneDevice {
    pub mac: MacAddr,
    pub last_ip: Ipv4Addr,
    pub label: String,
}

/// A device that's back at a different address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MovedDevice {
    pub mac: MacAddr,
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
}

/// One port on one device that opened or closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortChange {
    pub ip: Ipv4Addr,
    pub port: u16,
}

/// The parts of a finished scan that history needs.
pub struct ScanSummary<'a> {
    pub target: &'a str,
    pub ports_checked: &'a [u16],
    pub devices: &'a [Device],
}

/// The name a network is remembered under: the router's hardware address
/// when we know it, otherwise the range that was scanned.
pub fn network_key(devices: &[Device], target: &str) -> String {
    devices
        .iter()
        .find(|d| d.role == Some("router"))
        .and_then(|d| d.mac)
        .filter(|m| !m.is_zero() && !m.is_group())
        .map(|m| format!("router {m}"))
        .unwrap_or_else(|| format!("range {target}"))
}

/// A hardware address worth remembering a device by.
fn usable(mac: Option<MacAddr>) -> Option<MacAddr> {
    mac.filter(|m| !m.is_zero() && !m.is_group())
}

impl History {
    /// Compares a scan with what's remembered for `key`, then remembers
    /// every device in it. Devices with no known hardware address are skipped,
    /// since there's nothing reliable to recognise them by.
    pub fn compare_and_update(&mut self, key: &str, scan: &ScanSummary, now: u64) -> Comparison {
        let first_scan = !self.networks.contains_key(key);
        let network = self.networks.entry(key.to_string()).or_default();
        let known_before = network.devices.len();
        let previous_scan = network.last_scan;
        let same_range = network.last_target.as_deref() == Some(scan.target);
        let same_ports = network.ports_checked.as_slice() == scan.ports_checked;

        let mut new_devices = Vec::new();
        let mut moved = Vec::new();
        let mut opened = Vec::new();
        let mut closed = Vec::new();
        let mut seen = BTreeSet::new();

        for device in scan.devices {
            let Some(mac) = usable(device.mac) else {
                continue;
            };
            seen.insert(mac.to_string());
            let ports: Vec<u16> = device.open_ports.iter().map(|p| p.port).collect();
            match network.devices.get_mut(&mac.to_string()) {
                Some(known) => {
                    if known.last_ip != device.ip {
                        moved.push(MovedDevice {
                            mac,
                            from: known.last_ip,
                            to: device.ip,
                        });
                    }
                    // Only compare ports with a scan that saw this device and
                    // checked the same port list.
                    if same_ports && previous_scan == Some(known.last_seen) {
                        for &port in ports.iter().filter(|p| !known.open_ports.contains(p)) {
                            opened.push(PortChange {
                                ip: device.ip,
                                port,
                            });
                        }
                        for &port in known.open_ports.iter().filter(|p| !ports.contains(p)) {
                            closed.push(PortChange {
                                ip: device.ip,
                                port,
                            });
                        }
                    }
                    known.last_ip = device.ip;
                    known.last_seen = now;
                    known.times_seen += 1;
                    known.open_ports = ports;
                    known.name = device.name.clone().or(known.name.take());
                    known.maker = device.maker.clone().or(known.maker.take());
                }
                None => {
                    if !first_scan {
                        new_devices.push(device.ip);
                    }
                    network.devices.insert(
                        mac.to_string(),
                        KnownDevice {
                            last_ip: device.ip,
                            name: device.name.clone(),
                            maker: device.maker.clone(),
                            first_seen: now,
                            last_seen: now,
                            times_seen: 1,
                            open_ports: ports,
                            nickname: None,
                        },
                    );
                }
            }
        }

        // Devices the previous scan of the same range saw, but this one didn't.
        let mut gone = Vec::new();
        if same_range && let Some(previous) = previous_scan {
            for (mac_text, known) in &network.devices {
                if known.last_seen == previous && !seen.contains(mac_text) {
                    if let Some(mac) = MacAddr::parse(mac_text) {
                        gone.push(GoneDevice {
                            mac,
                            last_ip: known.last_ip,
                            label: known.display_name(),
                        });
                    }
                }
            }
        }

        network.last_scan = Some(now);
        network.scans += 1;
        network.last_target = Some(scan.target.to_string());
        network.ports_checked = scan.ports_checked.to_vec();
        self.version = FORMAT_VERSION;

        Comparison {
            first_scan,
            known_before,
            remembered: network.devices.len(),
            new_devices,
            previous_scan,
            gone,
            moved,
            opened,
            closed,
        }
    }

    /// The name you gave the device with this hardware address on network
    /// `key`, if any.
    pub fn nickname(&self, key: &str, mac: MacAddr) -> Option<&str> {
        self.networks
            .get(key)?
            .devices
            .get(&mac.to_string())?
            .nickname
            .as_deref()
    }

    /// Gives every remembered device with this hardware address a name, or
    /// removes the name when `nickname` is `None`. Returns how many entries
    /// changed (one per network the device has been seen on).
    pub fn set_nickname(&mut self, mac: MacAddr, nickname: Option<&str>) -> usize {
        let mut changed = 0;
        for network in self.networks.values_mut() {
            if let Some(known) = network.devices.get_mut(&mac.to_string()) {
                known.nickname = nickname.map(str::to_string);
                changed += 1;
            }
        }
        changed
    }
}

/// A saved time, shown in this computer's time zone, like
/// "Dec 10, 2026, 3:28 PM".
pub fn format_time(unix: u64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(unix as i64, 0).single() {
        Some(time) => time.format("%b %-d, %Y, %-I:%M %p").to_string(),
        None => "an unknown time".into(),
    }
}

/// The current time in seconds since 1970.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where the history file lives on this computer, or `None` if the usual
/// folders aren't set (rare; then history is simply skipped).
pub fn default_path() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        folder_from_env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        folder_from_env("HOME").map(|h| h.join("Library/Application Support"))
    } else {
        folder_from_env("XDG_DATA_HOME")
            .or_else(|| folder_from_env("HOME").map(|h| h.join(".local/share")))
    };
    base.map(|b| b.join("netscan").join("known-devices.json"))
}

/// A folder named by an environment variable, ignored if it's empty or not a
/// full path, so the file never lands in whatever folder netscan was run from.
fn folder_from_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// Reads the history file. A missing file just means no history yet.
///
/// A file that can't be understood (cut short, or edited by hand) is moved
/// aside to `known-devices.json.bak` rather than overwritten, so nothing is
/// silently lost, and the scan starts a fresh history.
pub fn load(path: &Path) -> io::Result<History> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(History::default()),
        Err(e) => return Err(e),
    };
    match serde_json::from_str::<History>(&text) {
        Ok(history) => Ok(history),
        Err(_) => {
            fs::rename(path, path.with_extension("json.bak"))?;
            Ok(History::default())
        }
    }
}

/// Writes the history file, creating its folder if needed. It writes to a
/// temporary file first and then swaps it in, so a crash halfway through
/// can't leave a half-written file behind.
pub fn save(path: &Path, history: &History) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let text = serde_json::to_string_pretty(history).map_err(io::Error::other)?;
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, text)?;
    fs::rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arp::MacAddr;

    fn device(ip: &str, mac: Option<&str>) -> Device {
        Device {
            mac: mac.map(|m| MacAddr::parse(m).unwrap()),
            ..Device::new(ip.parse().unwrap())
        }
    }

    fn summary(devices: &[Device]) -> ScanSummary<'_> {
        ScanSummary {
            target: "192.168.1.0/24",
            ports_checked: &[22, 80, 445],
            devices,
        }
    }

    fn with_ports(mut d: Device, ports: &[u16]) -> Device {
        for &port in ports {
            let known = crate::ports::describe(port);
            d.open_ports.push(crate::report::OpenPort {
                port,
                service: known.name,
                note: known.note,
                concern: known.concern,
            });
        }
        d
    }

    /// A fresh, empty folder for one test, removed when the test ends.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let dir =
                std::env::temp_dir().join(format!("netscan-test-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_first_scan_flags_nothing_and_later_scans_flag_newcomers() {
        let mut history = History::default();
        let first = vec![
            device("192.168.1.1", Some("a4:2b:b0:11:22:33")),
            device("192.168.1.20", Some("00:03:93:01:02:03")),
        ];
        let c = history.compare_and_update("home", &summary(&first), 100);
        assert!(c.first_scan);
        assert_eq!(c.known_before, 0);
        assert!(c.new_devices.is_empty());

        // Same devices, one at a new address, plus a newcomer.
        let second = vec![
            device("192.168.1.1", Some("a4:2b:b0:11:22:33")),
            device("192.168.1.21", Some("00:03:93:01:02:03")),
            device("192.168.1.77", Some("0c:ff:ff:12:34:56")),
        ];
        let c = history.compare_and_update("home", &summary(&second), 200);
        assert!(!c.first_scan);
        assert_eq!(c.known_before, 2);
        assert_eq!(c.remembered, 3);
        assert_eq!(
            c.new_devices,
            vec!["192.168.1.77".parse::<Ipv4Addr>().unwrap()]
        );

        let known = &history.networks["home"].devices["00:03:93:01:02:03"];
        assert_eq!(known.last_ip.to_string(), "192.168.1.21");
        assert_eq!((known.first_seen, known.last_seen), (100, 200));
    }

    #[test]
    fn changes_since_the_last_scan_are_reported() {
        let mut history = History::default();
        let first = vec![
            with_ports(device("192.168.1.10", Some("00:03:93:00:00:01")), &[22]),
            device("192.168.1.11", Some("00:03:93:00:00:02")),
            device("192.168.1.12", Some("00:03:93:00:00:03")),
        ];
        history.compare_and_update("home", &summary(&first), 100);

        let second = vec![
            with_ports(device("192.168.1.10", Some("00:03:93:00:00:01")), &[80]),
            device("192.168.1.31", Some("00:03:93:00:00:02")),
        ];
        let c = history.compare_and_update("home", &summary(&second), 200);
        assert_eq!(c.previous_scan, Some(100));
        assert!(c.anything_changed());
        assert_eq!(c.gone.len(), 1);
        assert_eq!(c.gone[0].last_ip.to_string(), "192.168.1.12");
        assert_eq!(c.moved.len(), 1);
        assert_eq!(
            (c.moved[0].from.to_string(), c.moved[0].to.to_string()),
            ("192.168.1.11".into(), "192.168.1.31".into())
        );
        assert_eq!(
            c.opened,
            vec![PortChange {
                ip: "192.168.1.10".parse().unwrap(),
                port: 80
            }]
        );
        assert_eq!(
            c.closed,
            vec![PortChange {
                ip: "192.168.1.10".parse().unwrap(),
                port: 22
            }]
        );

        // A third scan with nothing different reports nothing.
        let c = history.compare_and_update("home", &summary(&second), 300);
        assert!(!c.anything_changed(), "{c:?}");
        assert_eq!(history.networks["home"].scans, 3);
        assert_eq!(
            history.networks["home"].devices["00:03:93:00:00:01"].times_seen,
            3
        );
    }

    #[test]
    fn a_scan_of_a_different_range_doesnt_mark_devices_gone() {
        let mut history = History::default();
        let d = vec![device("192.168.1.10", Some("00:03:93:00:00:01"))];
        history.compare_and_update("home", &summary(&d), 1);
        let single = ScanSummary {
            target: "192.168.1.99/32",
            ports_checked: &[22, 80, 445],
            devices: &[],
        };
        let c = history.compare_and_update("home", &single, 2);
        assert!(c.gone.is_empty());
    }

    #[test]
    fn nicknames_are_kept_and_can_be_cleared() {
        let mut history = History::default();
        let mac = MacAddr::parse("00:03:93:00:00:01").unwrap();
        let d = vec![device("192.168.1.10", Some("00:03:93:00:00:01"))];
        history.compare_and_update("home", &summary(&d), 1);
        assert_eq!(history.set_nickname(mac, Some("Living room TV")), 1);
        history.compare_and_update("home", &summary(&d), 2);
        assert_eq!(history.nickname("home", mac), Some("Living room TV"));
        assert_eq!(history.set_nickname(mac, None), 1);
        assert_eq!(history.nickname("home", mac), None);
        let unseen = MacAddr::parse("00:03:93:99:99:99").unwrap();
        assert_eq!(history.set_nickname(unseen, Some("x")), 0);
    }

    #[test]
    fn version_1_files_still_load() {
        let v1 = r#"{"version":1,"networks":{"router a4:2b:b0:11:22:33":{"devices":{
            "00:03:93:00:00:01":{"last_ip":"192.168.1.10","name":null,"maker":"Apple",
            "first_seen":5,"last_seen":5}}}}}"#;
        let history: History = serde_json::from_str(v1).unwrap();
        let known = &history.networks["router a4:2b:b0:11:22:33"].devices["00:03:93:00:00:01"];
        assert_eq!(known.times_seen, 0);
        assert_eq!(known.nickname, None);
    }

    #[test]
    fn times_are_shown_in_a_readable_form() {
        let text = format_time(1_765_000_000);
        assert!(text.contains("2025"), "{text}");
        assert!(text.ends_with("AM") || text.ends_with("PM"), "{text}");
    }

    #[test]
    fn devices_without_a_hardware_address_are_not_remembered() {
        let mut history = History::default();
        history.compare_and_update("home", &summary(&[device("192.168.1.5", None)]), 1);
        let c = history.compare_and_update("home", &summary(&[device("192.168.1.5", None)]), 2);
        assert!(c.new_devices.is_empty());
        assert!(history.networks["home"].devices.is_empty());
    }

    #[test]
    fn each_network_has_its_own_list() {
        let mut history = History::default();
        let d = vec![device("192.168.1.20", Some("00:03:93:01:02:03"))];
        history.compare_and_update("home", &summary(&d), 1);
        let c = history.compare_and_update("friend", &summary(&d), 2);
        assert!(
            c.first_scan,
            "a new network starts without flagging anything"
        );
    }

    #[test]
    fn networks_are_keyed_by_the_routers_address() {
        let mut router = device("192.168.1.1", Some("a4:2b:b0:11:22:33"));
        router.role = Some("router");
        assert_eq!(
            network_key(&[router], "192.168.1.0/24"),
            "router a4:2b:b0:11:22:33"
        );
        assert_eq!(network_key(&[], "192.168.1.0/24"), "range 192.168.1.0/24");
    }

    #[test]
    fn the_history_file_is_always_a_full_path() {
        if let Some(path) = default_path() {
            assert!(path.is_absolute(), "{}", path.display());
            assert!(path.ends_with("netscan/known-devices.json"));
        }
    }

    #[test]
    fn history_survives_a_save_and_load() {
        let dir = TempDir::new("roundtrip");
        let path = dir.0.join("sub").join("known-devices.json");
        assert_eq!(load(&path).unwrap(), History::default(), "no file yet");

        let mut history = History::default();
        history.compare_and_update(
            "home",
            &summary(&[device("192.168.1.20", Some("00:03:93:01:02:03"))]),
            5,
        );
        save(&path, &history).unwrap();
        assert_eq!(load(&path).unwrap(), history);
    }

    #[test]
    fn a_damaged_file_is_set_aside_not_lost() {
        let dir = TempDir::new("damaged");
        let path = dir.0.join("known-devices.json");
        fs::write(&path, "{ not json").unwrap();
        assert_eq!(load(&path).unwrap(), History::default());
        assert!(!path.exists());
        assert_eq!(
            fs::read_to_string(dir.0.join("known-devices.json.bak")).unwrap(),
            "{ not json"
        );
    }
}
