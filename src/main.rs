//! The `netscan` command: reads what you typed, runs the scan, prints the
//! result. The real work happens in the library (start with `src/lib.rs`).

use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use clap::Parser;

use network_scanner::error::ScanError;
use network_scanner::findings;
use network_scanner::history;
use network_scanner::network::{self, LocalNetwork};
use network_scanner::report::{self, SelfInfo};
use network_scanner::subnet::{self, Subnet};
use network_scanner::{ScanOptions, ports, scan};

/// Lists the devices on your home network and flags open ports worth a look.
///
/// Only scan networks you own or have permission to scan. Scanning someone
/// else's network (school, work, a cafe) can break their rules or the law.
#[derive(Parser)]
#[command(name = "netscan", version)]
struct Cli {
    /// What to scan, like 192.168.1.0/24 or a single address like
    /// 192.168.1.40. Leave it out to scan the network this PC is on.
    #[arg(long)]
    target: Option<String>,

    /// Which adapter's network to scan, like "Wi-Fi" or "Ethernet".
    /// Leave it out to use the one this PC reaches the internet with.
    #[arg(long)]
    network: Option<String>,

    /// Ports to check, like 22,80,443 or 8000-8100. Leave it out to check
    /// the 25 ports home devices most often use.
    #[arg(long)]
    ports: Option<String>,

    /// How long to wait for each port, in milliseconds.
    #[arg(long, default_value_t = 500)]
    timeout_ms: u64,

    /// How many ports to check at the same time.
    #[arg(long, default_value_t = 256)]
    workers: usize,

    /// Skip looking up device names (a little faster).
    #[arg(long)]
    no_names: bool,

    /// Don't remember devices between scans. Normally netscan saves the
    /// devices it finds in a file on this PC, so the next scan can flag any
    /// device that's new. Nothing is ever sent anywhere.
    #[arg(long)]
    no_history: bool,

    /// Print the result as JSON instead of a readable summary.
    #[arg(long)]
    json: bool,

    /// Show this PC's network adapters and exit, without scanning.
    #[arg(long)]
    list_networks: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("netscan: {e}");
            ExitCode::from(2)
        }
    };
    // If someone double-clicked netscan.exe, Windows opened a window just for
    // it and would close that window the moment we finish, before anyone can
    // read the report. So in that case, wait for Enter first.
    if started_by_double_click() {
        eprintln!("\nPress Enter to close this window.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    code
}

/// True if this program has a console window all to itself, which on
/// Windows means it was started by double-clicking, not from PowerShell.
///
/// `GetConsoleProcessList` is a function built into Windows that lists the
/// programs sharing this console window. From PowerShell the list holds
/// PowerShell and us (2 or more). After a double-click it's only us (1).
#[cfg(windows)]
fn started_by_double_click() -> bool {
    unsafe extern "system" {
        fn GetConsoleProcessList(process_ids: *mut u32, count: u32) -> u32;
    }
    let mut ids = [0u32; 2];
    // Safety: we pass a real buffer and its true length, as Windows expects.
    let count = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) };
    count == 1
}

#[cfg(not(windows))]
fn started_by_double_click() -> bool {
    false
}

fn run(cli: Cli) -> Result<(), ScanError> {
    if cli.list_networks {
        print_networks(&network::all_networks());
        return Ok(());
    }

    let port_list = match &cli.ports {
        Some(text) => ports::parse_port_list(text)?,
        None => ports::default_ports(),
    };
    if cli.timeout_ms == 0 || cli.timeout_ms > 10_000 {
        return Err(ScanError::BadTarget(
            "--timeout-ms must be between 1 and 10000".into(),
        ));
    }

    // Work out which adapter we're on. With --target we still try, so the
    // report can label "this PC" and "router", but it's fine if it fails.
    let local = match &cli.network {
        Some(name) => Some(network::network_named(name)?),
        None if cli.target.is_some() => network::default_network().ok(),
        None => Some(network::default_network()?),
    };

    let target = match (&cli.target, &local) {
        (Some(text), _) => text.parse::<Subnet>()?,
        (None, Some(net)) => {
            let (subnet, narrowed) = subnet::default_scan_range(net.my_ip, net.prefix_len);
            if narrowed && !cli.json {
                let whole = Subnet::new(net.my_ip, net.prefix_len)?;
                eprintln!(
                    "Note: your network ({whole}) is bigger than a home network, so only the \
                     addresses around this PC ({subnet}) will be scanned.\n\
                     If this is school or work Wi-Fi, check that you're allowed to scan it.\n"
                );
            }
            subnet
        }
        (None, None) => unreachable!("default_network either succeeded or returned an error"),
    };
    target.check_safe_to_scan()?;

    let me = SelfInfo {
        my_ip: local.as_ref().map(|n| n.my_ip),
        my_mac: local.as_ref().and_then(|n| n.my_mac),
        gateway: local.as_ref().and_then(|n| n.gateway),
    };
    let total = target.hosts().len() * port_list.len();
    let progress = AtomicUsize::new(0);
    let finished = AtomicBool::new(false);
    let show_progress = !cli.json;

    if show_progress {
        eprintln!(
            "Scanning {target}: {} addresses x {} ports.",
            target.hosts().len(),
            port_list.len()
        );
    }

    // Run the scan, and meanwhile keep a progress line updated on screen.
    let mut result = std::thread::scope(|s| {
        if show_progress {
            s.spawn(|| {
                while !finished.load(Ordering::Relaxed) {
                    let done = progress.load(Ordering::Relaxed);
                    eprint!("\r  checked {done} of {total} ");
                    let _ = std::io::stderr().flush();
                    std::thread::sleep(Duration::from_millis(250));
                }
                eprintln!("\r  checked {total} of {total}. Done.");
            });
        }
        let result = scan(ScanOptions {
            target,
            ports: port_list,
            timeout: Duration::from_millis(cli.timeout_ms),
            workers: cli.workers,
            look_up_names: !cli.no_names,
            me,
            adapter: local.as_ref().map(|n| n.display_name().to_string()),
            progress: &progress,
        });
        finished.store(true, Ordering::Relaxed);
        result
    })?;
    if !cli.no_history {
        compare_with_history(&mut result);
    }

    if cli.json {
        let text = serde_json::to_string_pretty(&result).expect("a report always turns into JSON");
        println!("{text}");
    } else {
        eprintln!();
        print!("{}", report::render_text(&result));
    }
    Ok(())
}

/// Compares the scan with the devices remembered from earlier scans, adds a
/// finding for each new one, and saves the updated list. Problems with the
/// history file are reported but never stop the scan.
fn compare_with_history(report: &mut report::ScanReport) {
    let Some(path) = history::default_path() else {
        return;
    };
    let mut known = match history::load(&path) {
        Ok(known) => known,
        Err(e) => {
            eprintln!(
                "Note: couldn't read the saved device list at {} ({e}), so new devices \
                 can't be flagged this time.",
                path.display()
            );
            return;
        }
    };
    let key = history::network_key(&report.devices, &report.target);
    let comparison = known.compare_and_update(&key, &report.devices, history::now());
    report.findings.extend(findings::new_devices(
        &report.devices,
        &comparison.new_devices,
    ));
    findings::sort(&mut report.findings);
    report.history = Some(comparison);
    if let Err(e) = history::save(&path, &known) {
        eprintln!(
            "Note: couldn't save the device list to {} ({e}).",
            path.display()
        );
    }
}

fn print_networks(networks: &[LocalNetwork]) {
    if networks.is_empty() {
        println!("No connected adapters with a private IPv4 address were found.");
        return;
    }
    println!("Network adapters on this PC:\n");
    for n in networks {
        let subnet = Subnet::new(n.my_ip, n.prefix_len)
            .map(|s| s.to_string())
            .unwrap_or_default();
        println!("  {}", n.display_name());
        println!("    this PC: {}   network: {subnet}", n.my_ip);
        if let Some(gw) = n.gateway {
            println!("    router:  {gw}");
        }
        println!();
    }
    println!("Use --network \"NAME\" to scan a specific one.");
}
