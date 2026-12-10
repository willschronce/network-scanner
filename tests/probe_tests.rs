//! Tests that really open connections, but only to this same computer
//! (127.0.0.1, "localhost"), so they never touch any network.

use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use network_scanner::probe::{PortState, check_port, scan_hosts};

const LOCALHOST: Ipv4Addr = Ipv4Addr::LOCALHOST;

/// Asks the system for a free port and starts listening on it, like a tiny
/// server. The listener stays open as long as the returned value exists.
fn start_listener() -> (TcpListener, u16) {
    let listener = TcpListener::bind((LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Finds a port with nothing listening on it: open one, note it, close it.
fn free_port() -> u16 {
    let (listener, port) = start_listener();
    drop(listener);
    port
}

#[test]
fn a_listening_port_is_found_open() {
    let (_listener, port) = start_listener();
    assert_eq!(
        check_port(LOCALHOST, port, Duration::from_secs(1)),
        PortState::Open
    );
}

#[test]
fn a_port_with_nothing_listening_is_not_open() {
    let port = free_port();
    // Linux and macOS answer "closed" at once; Windows retries for a while
    // first, so with a short wait it can come back as "no answer" instead.
    let state = check_port(LOCALHOST, port, Duration::from_secs(1));
    assert_ne!(state, PortState::Open);
}

#[test]
fn scanning_reports_only_the_open_ports() {
    let (_a, open_a) = start_listener();
    let (_b, open_b) = start_listener();
    let closed = free_port();
    let progress = AtomicUsize::new(0);

    let probes = scan_hosts(
        &[LOCALHOST],
        &[open_a, open_b, closed],
        Duration::from_secs(1),
        8,
        &progress,
    );

    assert_eq!(probes.len(), 1);
    let mut expected = vec![open_a, open_b];
    expected.sort_unstable();
    assert_eq!(probes[0].open_ports, expected);
    assert!(probes[0].answered);
    assert_eq!(
        progress.load(Ordering::Relaxed),
        3,
        "every knock is counted"
    );
}

#[test]
fn the_full_scan_refuses_addresses_that_arent_private() {
    // The library double-checks on its own, so even code that skips the
    // command line can't point it at the internet.
    let progress = AtomicUsize::new(0);
    let result = network_scanner::scan(network_scanner::ScanOptions {
        target: "8.8.8.8".parse().unwrap(),
        ports: vec![80],
        timeout: Duration::from_millis(100),
        workers: 1,
        look_up_names: false,
        me: Default::default(),
        adapter: None,
        progress: &progress,
    });
    assert!(result.is_err());
    assert_eq!(
        progress.load(Ordering::Relaxed),
        0,
        "nothing was knocked on"
    );
}
