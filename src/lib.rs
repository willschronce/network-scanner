//! # netscan: see what's on your home network
//!
//! Start here. This file explains the big picture and ties the pieces
//! together; each piece lives in its own file.
//!
//! A scan happens in six steps:
//!
//! 1. **Find your network** (`network.rs`). Ask the operating system which
//!    Wi-Fi or Ethernet adapter it uses, what address it got (say
//!    `192.168.1.23`) and how big the network is (say `/24`, 254 addresses).
//! 2. **Check it's safe to scan** (`subnet.rs`). Only private home-network
//!    addresses, and at most 1024 of them. Public internet addresses are
//!    always refused.
//! 3. **Knock on doors** (`probe.rs`). Try to connect to a list of common
//!    ports (`ports.rs`) on every address, many at a time.
//! 4. **Read the ARP table** (`arp.rs`). Knocking made this computer ask
//!    "who has this address?" for every address, and every real device
//!    answered, even ones whose firewall ignores us. The operating system
//!    keeps those answers in its ARP table, which also gives each device's
//!    hardware (MAC) address. From that we look up who made each device
//!    (`maker.rs`), then ask for device names (`names.rs`).
//! 5. **Look for anything suspicious** (`findings.rs`). A device pretending
//!    to be the router, risky services like Telnet, hardware addresses no
//!    maker owns, and (using `history.rs`) devices new since the last scan.
//! 6. **Write the report** (`report.rs`). One entry per device, with open
//!    ports explained, followed by the findings.
//!
//! None of this needs admin rights: it only uses normal connections, the
//! kind a web browser makes, and reads lists the system already keeps.

pub mod arp;
pub mod error;
pub mod findings;
pub mod history;
pub mod html;
pub mod kind;
pub mod maker;
pub mod names;
pub mod network;
pub mod output;
pub mod ports;
pub mod probe;
pub mod report;
pub mod subnet;

use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use error::ScanError;
use report::{ScanReport, SelfInfo};
use subnet::Subnet;

/// Everything a scan needs to know.
pub struct ScanOptions<'a> {
    pub target: Subnet,
    pub ports: Vec<u16>,
    /// How long to wait for each knock before giving up.
    pub timeout: Duration,
    /// How many knocks to run at the same time.
    pub workers: usize,
    pub look_up_names: bool,
    /// What we know about this PC and its router, for labelling.
    pub me: SelfInfo,
    pub adapter: Option<String>,
    /// Counts finished knocks, so the caller can show progress.
    pub progress: &'a AtomicUsize,
}

/// Runs a whole scan (steps 2 to 6 above, except the history comparison,
/// which the caller does) and returns the report.
pub fn scan(options: ScanOptions) -> Result<ScanReport, ScanError> {
    let started = Instant::now();
    options.target.check_safe_to_scan()?;

    let hosts = options.target.hosts();
    let probes = probe::scan_hosts(
        &hosts,
        &options.ports,
        options.timeout,
        options.workers,
        options.progress,
    );

    // Some devices answer "who has this address?" a moment late. A short
    // pause lets those answers reach the ARP table before we read it.
    std::thread::sleep(Duration::from_millis(500));
    let neighbors = arp::read_system_table();

    let mut devices = report::build_devices(
        &options.target,
        &probes,
        &neighbors,
        &Default::default(),
        &options.me,
    );
    if options.look_up_names {
        let ips: Vec<_> = devices.iter().map(|d| d.ip).collect();
        let names = names::lookup_names(&ips, Duration::from_secs(3));
        for device in &mut devices {
            device.name = names.get(&device.ip).cloned();
        }
        report::classify(&mut devices);
    }

    Ok(ScanReport {
        version: env!("CARGO_PKG_VERSION"),
        scanned_at: history::now(),
        target: options.target.to_string(),
        adapter: options.adapter,
        my_ip: options.me.my_ip,
        gateway: options.me.gateway,
        ports_checked: options.ports,
        addresses_checked: hosts.len(),
        seconds: started.elapsed().as_secs_f64(),
        findings: findings::analyze(&devices),
        history: None,
        devices,
    })
}
