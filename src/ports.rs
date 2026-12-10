//! Ports: the numbered "doors" a device can answer on.
//!
//! A device on the network can run several programs that accept connections
//! at once. Each one listens on a *port*, a number from 1 to 65535. Web pages
//! use port 80 (or 443 when encrypted), Windows file sharing uses 445, and so
//! on. An *open* port means some program is listening there.
//!
//! An open port isn't a problem by itself: your router answering on port 80
//! is just its settings page. But some ports are worth a second look, because
//! the program behind them sends passwords in plain text or is a favourite
//! target for attacks. This file lists the ports we check and says, in plain
//! words, what each one usually means.

use crate::error::ScanError;

/// How much attention an open port deserves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Concern {
    /// Normal to see on a home network.
    Info,
    /// Worth checking that you meant it to be open.
    Caution,
}

/// What we know about one well-known port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownPort {
    pub number: u16,
    /// The short name people use for the service, like "HTTPS".
    pub name: &'static str,
    /// One plain sentence on what it usually is.
    pub note: &'static str,
    pub concern: Concern,
}

/// The ports checked by default: the ones home devices most often have open.
/// Keeping the list short keeps a scan of a whole home network to seconds.
#[rustfmt::skip] // keep this table one port per line, so it reads like a list
pub const COMMON_PORTS: &[KnownPort] = &[
    KnownPort { number: 21, name: "FTP", note: "File transfer that sends passwords unencrypted.", concern: Concern::Caution },
    KnownPort { number: 22, name: "SSH", note: "Encrypted remote login. Fine if you set it up yourself.", concern: Concern::Info },
    KnownPort { number: 23, name: "Telnet", note: "Old remote login with no encryption at all. Should almost never be open.", concern: Concern::Caution },
    KnownPort { number: 53, name: "DNS", note: "Turns names into addresses. Normal on a router.", concern: Concern::Info },
    KnownPort { number: 80, name: "HTTP", note: "A web page, often a device's settings page. Unencrypted.", concern: Concern::Info },
    KnownPort { number: 135, name: "MS-RPC", note: "Windows background services. Normal on Windows PCs.", concern: Concern::Info },
    KnownPort { number: 139, name: "NetBIOS", note: "Older Windows file and printer sharing.", concern: Concern::Info },
    KnownPort { number: 443, name: "HTTPS", note: "An encrypted web page or settings page.", concern: Concern::Info },
    KnownPort { number: 445, name: "SMB", note: "Windows file sharing. Fine at home, but it should never be reachable from the internet.", concern: Concern::Info },
    KnownPort { number: 554, name: "RTSP", note: "A camera's video stream. Check that it asks for a password.", concern: Concern::Caution },
    KnownPort { number: 631, name: "IPP", note: "Network printing.", concern: Concern::Info },
    KnownPort { number: 1883, name: "MQTT", note: "Smart-home messaging that often has no password.", concern: Concern::Caution },
    KnownPort { number: 3306, name: "MySQL", note: "A database. Usually shouldn't be open to the whole network.", concern: Concern::Caution },
    KnownPort { number: 3389, name: "RDP", note: "Windows Remote Desktop, a common target for password guessing.", concern: Concern::Caution },
    KnownPort { number: 5000, name: "UPnP/AirPlay", note: "Media streaming or a device's control page.", concern: Concern::Info },
    KnownPort { number: 5357, name: "WSD", note: "Windows device discovery, used by printers and PCs.", concern: Concern::Info },
    KnownPort { number: 5900, name: "VNC", note: "Screen sharing, often protected by a weak password.", concern: Concern::Caution },
    KnownPort { number: 7000, name: "AirPlay", note: "Apple screen and audio sharing.", concern: Concern::Info },
    KnownPort { number: 8008, name: "Chromecast", note: "Google Cast devices like Chromecast and smart speakers.", concern: Concern::Info },
    KnownPort { number: 8009, name: "Chromecast", note: "Google Cast control channel.", concern: Concern::Info },
    KnownPort { number: 8080, name: "HTTP-alt", note: "A second web page, often a device or app's control panel.", concern: Concern::Info },
    KnownPort { number: 8443, name: "HTTPS-alt", note: "A second encrypted web page or control panel.", concern: Concern::Info },
    KnownPort { number: 9100, name: "Printer", note: "Raw printing. Normal on printers.", concern: Concern::Info },
    KnownPort { number: 32400, name: "Plex", note: "Plex media server.", concern: Concern::Info },
    KnownPort { number: 62078, name: "iPhone sync", note: "An iPhone or iPad's Wi-Fi sync service.", concern: Concern::Info },
];

/// Looks up what we know about a port number. Ports not in our list get a
/// generic description, so `--ports` can still check any number.
pub fn describe(number: u16) -> KnownPort {
    COMMON_PORTS
        .iter()
        .copied()
        .find(|p| p.number == number)
        .unwrap_or(KnownPort {
            number,
            name: "unknown",
            note: "Not a port this tool knows. Something on the device is listening here.",
            concern: Concern::Info,
        })
}

/// The default list of port numbers to check.
pub fn default_ports() -> Vec<u16> {
    COMMON_PORTS.iter().map(|p| p.number).collect()
}

/// The most ports one `--ports` list may hold, so a scan of a whole network
/// stays quick and gentle.
pub const MAX_PORTS: usize = 1024;

/// Reads a port list like `22,80,8000-8010` into numbers. Ranges include both
/// ends. Duplicates are removed and the result is sorted.
pub fn parse_port_list(text: &str) -> Result<Vec<u16>, ScanError> {
    let mut ports = Vec::new();
    for piece in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (start, end) = match piece.split_once('-') {
            Some((a, b)) => (parse_one(a)?, parse_one(b)?),
            None => {
                let p = parse_one(piece)?;
                (p, p)
            }
        };
        if start > end {
            return Err(ScanError::BadPorts(format!(
                "'{piece}' runs backwards; write the smaller number first"
            )));
        }
        ports.extend(start..=end);
        if ports.len() > MAX_PORTS {
            return Err(ScanError::BadPorts(format!(
                "that's more than {MAX_PORTS} ports; pick a shorter list"
            )));
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err(ScanError::BadPorts("the port list is empty".into()));
    }
    Ok(ports)
}

fn parse_one(text: &str) -> Result<u16, ScanError> {
    match text.trim().parse::<u16>() {
        Ok(0) | Err(_) => Err(ScanError::BadPorts(format!(
            "'{}' is not a port number (ports go from 1 to 65535)",
            text.trim()
        ))),
        Ok(n) => Ok(n),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_list_has_no_duplicates_and_is_sorted() {
        let ports = default_ports();
        let mut sorted = ports.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(ports, sorted);
    }

    #[test]
    fn risky_ports_are_flagged() {
        assert_eq!(describe(23).concern, Concern::Caution);
        assert_eq!(describe(3389).concern, Concern::Caution);
        assert_eq!(describe(443).concern, Concern::Info);
    }

    #[test]
    fn unknown_ports_still_get_a_description() {
        let p = describe(12345);
        assert_eq!(p.number, 12345);
        assert_eq!(p.name, "unknown");
    }

    #[test]
    fn port_lists_and_ranges_are_read_correctly() {
        assert_eq!(parse_port_list("80").unwrap(), vec![80]);
        assert_eq!(parse_port_list("443, 22,80,22").unwrap(), vec![22, 80, 443]);
        assert_eq!(
            parse_port_list("8000-8003").unwrap(),
            vec![8000, 8001, 8002, 8003]
        );
    }

    #[test]
    fn bad_port_lists_are_rejected() {
        assert!(parse_port_list("0").is_err());
        assert!(parse_port_list("70000").is_err());
        assert!(parse_port_list("90-80").is_err());
        assert!(parse_port_list("http").is_err());
        assert!(parse_port_list("").is_err());
        assert!(parse_port_list("1-65535").is_err());
    }
}
