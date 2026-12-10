//! Device names: asking "what is this address called?"
//!
//! Many home routers remember the name each device gave when it joined
//! (like "My-iPhone" or "DESKTOP-4F2K"), and Windows can also ask devices
//! directly. The operating system does the asking for us; we just call it.
//!
//! A name lookup for an address with no name can take a few seconds to give
//! up. So we start every lookup at once on its own thread and collect
//! whatever answers arrive before a deadline. Lookups still running at the
//! deadline are simply ignored.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Looks up names for `addrs`, waiting at most `wait` in total.
pub fn lookup_names(addrs: &[Ipv4Addr], wait: Duration) -> HashMap<Ipv4Addr, String> {
    let (sender, receiver) = mpsc::channel();
    for &addr in addrs {
        let sender = sender.clone();
        // A detached thread: if it's still waiting when we stop listening,
        // it finishes (or is cleaned up when the program exits) on its own.
        std::thread::spawn(move || {
            if let Ok(name) = dns_lookup::lookup_addr(&IpAddr::V4(addr)) {
                let _ = sender.send((addr, name));
            }
        });
    }
    drop(sender);

    let deadline = Instant::now() + wait;
    let mut names = HashMap::new();
    while names.len() < addrs.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(left) {
            Ok((addr, name)) => {
                if let Some(name) = clean_name(&name, addr) {
                    names.insert(addr, name);
                }
            }
            // Out of time, or every lookup has finished.
            Err(_) => break,
        }
    }
    names
}

/// Tidies a looked-up name: drops a trailing dot and the common home-router
/// suffixes like ".lan" or ".home", and ignores "names" that are just the
/// address written out again.
pub fn clean_name(name: &str, addr: Ipv4Addr) -> Option<String> {
    let mut name = name.trim().trim_end_matches('.');
    for suffix in [".lan", ".home", ".local", ".localdomain", ".home.arpa"] {
        if let Some(short) = name.strip_suffix(suffix) {
            name = short;
            break;
        }
    }
    if name.is_empty() || name == addr.to_string() || name.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    Some(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_tidied() {
        let a = Ipv4Addr::new(192, 168, 1, 40);
        assert_eq!(
            clean_name("My-iPhone.lan.", a).as_deref(),
            Some("My-iPhone")
        );
        assert_eq!(clean_name("printer.home", a).as_deref(), Some("printer"));
        assert_eq!(
            clean_name("nas.example.com", a).as_deref(),
            Some("nas.example.com")
        );
        assert_eq!(clean_name("192.168.1.40", a), None);
        assert_eq!(clean_name("", a), None);
    }
}
