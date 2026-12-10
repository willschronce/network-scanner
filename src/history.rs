//! History: remembering which devices have been seen before.
//!
//! A single scan can't tell a neighbour's laptop from your own. But a device
//! that wasn't there yesterday is worth a look, so after each scan netscan
//! saves the hardware (MAC) addresses it found in a small file on this
//! computer, and the next scan compares against it.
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

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::report::Device;

/// The file's format version, so a future netscan can tell old files apart.
const FORMAT_VERSION: u32 = 1;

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

impl History {
    /// Compares a scan with what's remembered for `key`, then remembers
    /// every device in it. Devices with no known hardware address are skipped,
    /// since there's nothing reliable to recognise them by.
    pub fn compare_and_update(&mut self, key: &str, devices: &[Device], now: u64) -> Comparison {
        let first_scan = !self.networks.contains_key(key);
        let network = self.networks.entry(key.to_string()).or_default();
        let known_before = network.devices.len();
        let mut new_devices = Vec::new();

        for device in devices {
            let Some(mac) = device.mac.filter(|m| !m.is_zero() && !m.is_group()) else {
                continue;
            };
            match network.devices.get_mut(&mac.to_string()) {
                Some(known) => {
                    known.last_ip = device.ip;
                    known.last_seen = now;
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
                        },
                    );
                }
            }
        }
        Comparison {
            first_scan,
            known_before,
            remembered: network.devices.len(),
            new_devices,
        }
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
            ip: ip.parse().unwrap(),
            mac: mac.map(|m| MacAddr::parse(m).unwrap()),
            maker: None,
            name: None,
            role: None,
            private_mac: false,
            open_ports: Vec::new(),
        }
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
        let c = history.compare_and_update("home", &first, 100);
        assert!(c.first_scan);
        assert_eq!(c.known_before, 0);
        assert!(c.new_devices.is_empty());

        // Same devices, one at a new address, plus a newcomer.
        let second = vec![
            device("192.168.1.1", Some("a4:2b:b0:11:22:33")),
            device("192.168.1.21", Some("00:03:93:01:02:03")),
            device("192.168.1.77", Some("0c:ff:ff:12:34:56")),
        ];
        let c = history.compare_and_update("home", &second, 200);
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
    fn devices_without_a_hardware_address_are_not_remembered() {
        let mut history = History::default();
        history.compare_and_update("home", &[device("192.168.1.5", None)], 1);
        let c = history.compare_and_update("home", &[device("192.168.1.5", None)], 2);
        assert!(c.new_devices.is_empty());
        assert!(history.networks["home"].devices.is_empty());
    }

    #[test]
    fn each_network_has_its_own_list() {
        let mut history = History::default();
        let d = vec![device("192.168.1.20", Some("00:03:93:01:02:03"))];
        history.compare_and_update("home", &d, 1);
        let c = history.compare_and_update("friend", &d, 2);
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
            &[device("192.168.1.20", Some("00:03:93:01:02:03"))],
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
