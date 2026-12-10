//! The `netscan` command: reads what you typed, runs the scan, saves and
//! opens the results page. The real work happens in the library (start with
//! `src/lib.rs`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};

use network_scanner::arp::MacAddr;
use network_scanner::error::ScanError;
use network_scanner::history::{self, History, ScanSummary};
use network_scanner::network::{self, LocalNetwork};
use network_scanner::report::{self, ScanReport, SelfInfo};
use network_scanner::subnet::{self, Subnet};
use network_scanner::{ScanOptions, findings, html, output, ports, scan};

/// Lists the devices on your home network and flags anything suspicious.
///
/// Run it with no options to scan the network this PC is on. The full
/// results are saved as a web page in Documents\netscan and opened in your
/// browser.
///
/// Only scan networks you own or have permission to scan. Scanning someone
/// else's network (school, work, a cafe) can break their rules or the law.
#[derive(Parser)]
#[command(name = "netscan", version, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    #[command(flatten)]
    scan: ScanArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Give a device your own name, shown in every future report.
    ///
    /// Example: netscan label a4:2b:b0:11:22:33 "Living room TV"
    Label {
        /// The device's hardware (MAC) address, as shown in the report.
        mac: String,
        /// The name to give it. Leave it out with --clear.
        name: Option<String>,
        /// Remove the name you gave this device.
        #[arg(long, conflicts_with = "name")]
        clear: bool,
    },
    /// List the devices netscan remembers from earlier scans.
    Devices,
}

#[derive(Args)]
struct ScanArgs {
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

    /// Save the results page in this folder instead of Documents\netscan.
    #[arg(long, value_name = "FOLDER")]
    output: Option<PathBuf>,

    /// Don't open the results page in the browser after the scan.
    #[arg(long)]
    no_open: bool,

    /// Don't save a results page; only show the summary here.
    #[arg(long)]
    no_report: bool,

    /// Show the full text report here, not just the summary.
    #[arg(long)]
    text: bool,

    /// Print the result as JSON instead (for other programs). Saves no
    /// results page unless --output is also given.
    #[arg(long)]
    json: bool,

    /// Don't remember devices between scans. Normally netscan keeps a small
    /// file on this PC so the next scan can say what changed. Nothing is
    /// ever sent anywhere.
    #[arg(long)]
    no_history: bool,

    /// Show this PC's network adapters and exit, without scanning.
    #[arg(long)]
    list_networks: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Command::Label { mac, name, clear }) => label(&mac, name.as_deref(), clear),
        Some(Command::Devices) => list_devices(),
        None => run_scan(cli.scan),
    };
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("netscan: {e}");
            ExitCode::from(2)
        }
    };
    // If someone double-clicked netscan.exe, Windows opened a window just for
    // it and would close that window the moment we finish, before anyone can
    // read the summary. So in that case, wait for Enter first.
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

fn run_scan(args: ScanArgs) -> Result<(), ScanError> {
    if args.list_networks {
        print_networks(&network::all_networks());
        return Ok(());
    }

    let port_list = match &args.ports {
        Some(text) => ports::parse_port_list(text)?,
        None => ports::default_ports(),
    };
    if args.timeout_ms == 0 || args.timeout_ms > 10_000 {
        return Err(ScanError::BadTarget(
            "--timeout-ms must be between 1 and 10000".into(),
        ));
    }

    // Work out which adapter we're on. With --target we still try, so the
    // report can label "this PC" and "router", but it's fine if it fails.
    let local = match &args.network {
        Some(name) => Some(network::network_named(name)?),
        None if args.target.is_some() => network::default_network().ok(),
        None => Some(network::default_network()?),
    };

    let target = match (&args.target, &local) {
        (Some(text), _) => text.parse::<Subnet>()?,
        (None, Some(net)) => {
            let (subnet, narrowed) = subnet::default_scan_range(net.my_ip, net.prefix_len);
            if narrowed && !args.json {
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
    let show_progress = !args.json;

    if show_progress {
        eprintln!(
            "netscan {}: scanning {target} ({} addresses, {} ports)",
            env!("CARGO_PKG_VERSION"),
            target.hosts().len(),
            port_list.len()
        );
    }

    // Run the scan, and meanwhile keep a progress bar updated on screen.
    let mut result = std::thread::scope(|s| {
        if show_progress {
            s.spawn(|| {
                while !finished.load(Ordering::Relaxed) {
                    let done = progress.load(Ordering::Relaxed);
                    eprint!("\r  {} ", progress_bar(done, total));
                    let _ = std::io::stderr().flush();
                    std::thread::sleep(Duration::from_millis(200));
                }
                eprintln!("\r  {} done", progress_bar(total, total));
            });
        }
        let result = scan(ScanOptions {
            target,
            ports: port_list,
            timeout: Duration::from_millis(args.timeout_ms),
            workers: args.workers,
            look_up_names: !args.no_names,
            me,
            adapter: local.as_ref().map(|n| n.display_name().to_string()),
            progress: &progress,
        });
        finished.store(true, Ordering::Relaxed);
        result
    })?;

    if !args.no_history {
        remember(&mut result);
    }

    if args.json {
        let text = serde_json::to_string_pretty(&result).expect("a report always turns into JSON");
        println!("{text}");
        if let Some(dir) = &args.output {
            save_and_open(&result, dir, true, false);
        }
        return Ok(());
    }

    eprintln!();
    if args.text {
        print!("{}", report::render_text(&result));
    } else {
        print!("{}", report::render_summary(&result));
    }
    if !args.no_report {
        match args.output.clone().or_else(output::default_reports_dir) {
            Some(dir) => save_and_open(&result, &dir, false, !args.no_open),
            None => eprintln!(
                "\nNote: couldn't find a folder to save the results page in. \
                 Use --output FOLDER to choose one."
            ),
        }
    }
    Ok(())
}

/// A text progress bar like `[##########----------]  50%`.
fn progress_bar(done: usize, total: usize) -> String {
    const WIDTH: usize = 30;
    let fraction = if total == 0 {
        1.0
    } else {
        (done as f64 / total as f64).min(1.0)
    };
    let filled = (fraction * WIDTH as f64).round() as usize;
    format!(
        "[{}{}] {:>3}%",
        "#".repeat(filled),
        "-".repeat(WIDTH - filled),
        (fraction * 100.0).round() as u32
    )
}

/// Saves the results page in `dir` and, if asked, opens it in the browser.
/// Problems are reported but don't fail the scan, whose summary is already
/// on screen.
fn save_and_open(report: &ScanReport, dir: &Path, quiet: bool, open: bool) {
    let name = output::report_file_name(chrono::Local::now());
    let page = html::render(report);
    let path = match output::save_report(dir, &name, &page) {
        Ok(path) => std::path::absolute(&path).unwrap_or(path),
        Err(e) => {
            eprintln!(
                "\nNote: couldn't save the results page in {} ({e}).",
                dir.display()
            );
            return;
        }
    };
    if !quiet {
        println!("\nFull report: {}", path.display());
    }
    if open {
        match output::open_in_browser(&path) {
            Ok(()) => println!("Opening it in your browser."),
            Err(_) => println!("Open that file in any web browser to see it."),
        }
    }
}

/// Loads netscan's memory, compares the scan with it (adding a finding for
/// each new device and your own names for devices you labelled), and saves
/// the updated memory. Problems with the memory file are reported but
/// never stop the scan.
fn remember(report: &mut ScanReport) {
    let Some(path) = history::default_path() else {
        return;
    };
    let mut known = match history::load(&path) {
        Ok(known) => known,
        Err(e) => {
            eprintln!(
                "Note: couldn't read netscan's memory at {} ({e}), so changes since the \
                 last scan can't be shown this time.",
                path.display()
            );
            return;
        }
    };
    let key = history::network_key(&report.devices, &report.target);
    let comparison = known.compare_and_update(
        &key,
        &ScanSummary {
            target: &report.target,
            ports_checked: &report.ports_checked,
            devices: &report.devices,
        },
        history::now(),
    );
    for device in &mut report.devices {
        device.nickname = device
            .mac
            .and_then(|mac| known.nickname(&key, mac))
            .map(str::to_string);
    }
    report.findings.extend(findings::new_devices(
        &report.devices,
        &comparison.new_devices,
    ));
    findings::sort(&mut report.findings);
    report.history = Some(comparison);
    if let Err(e) = history::save(&path, &known) {
        eprintln!(
            "Note: couldn't save netscan's memory to {} ({e}).",
            path.display()
        );
    }
}

/// Loads the memory file, or explains why it can't be used.
fn load_memory() -> Result<(PathBuf, History), ScanError> {
    let path = history::default_path().ok_or_else(|| {
        ScanError::Memory("couldn't find a folder for netscan's memory on this PC".into())
    })?;
    let known = history::load(&path).map_err(|e| {
        ScanError::Memory(format!(
            "couldn't read netscan's memory at {} ({e})",
            path.display()
        ))
    })?;
    Ok((path, known))
}

/// The longest name `netscan label` accepts.
const MAX_LABEL: usize = 60;

/// `netscan label MAC "Name"` and `netscan label MAC --clear`.
fn label(mac_text: &str, name: Option<&str>, clear: bool) -> Result<(), ScanError> {
    let mac = MacAddr::parse(mac_text).ok_or_else(|| {
        ScanError::Memory(format!(
            "'{mac_text}' isn't a hardware address. Copy one from the report; they look \
             like a4:2b:b0:11:22:33."
        ))
    })?;
    let name = match (name.map(str::trim), clear) {
        (_, true) => None,
        (Some(n), false) if n.is_empty() || n.chars().any(char::is_control) => {
            return Err(ScanError::Memory(
                "the name must be plain text and not empty".into(),
            ));
        }
        (Some(n), false) if n.chars().count() > MAX_LABEL => {
            return Err(ScanError::Memory(format!(
                "that name is longer than {MAX_LABEL} characters; pick a shorter one"
            )));
        }
        (Some(n), false) => Some(n),
        (None, false) => {
            return Err(ScanError::Memory(
                "give a name after the address, or use --clear to remove one. Example: \
                 netscan label a4:2b:b0:11:22:33 \"Living room TV\""
                    .into(),
            ));
        }
    };

    let (path, mut known) = load_memory()?;
    if known.set_nickname(mac, name) == 0 {
        return Err(ScanError::Memory(format!(
            "netscan hasn't seen a device with the address {mac} yet. Run a scan first, then \
             copy the address from the report."
        )));
    }
    history::save(&path, &known).map_err(|e| {
        ScanError::Memory(format!(
            "couldn't save netscan's memory to {} ({e})",
            path.display()
        ))
    })?;
    match name {
        Some(n) => println!("{mac} is now called \"{n}\" in future reports."),
        None => println!("Removed your name for {mac}."),
    }
    Ok(())
}

/// `netscan devices`: every remembered device, network by network.
fn list_devices() -> Result<(), ScanError> {
    let (path, known) = load_memory()?;
    if known.networks.is_empty() {
        println!("netscan doesn't remember any devices yet. Run a scan first.");
        return Ok(());
    }
    for (key, net) in &known.networks {
        let last = net
            .last_scan
            .map(history::format_time)
            .unwrap_or_else(|| "an unknown time".into());
        println!(
            "Network with {key}: {} devices, scanned {} time{}, last on {last}\n",
            net.devices.len(),
            net.scans,
            if net.scans == 1 { "" } else { "s" }
        );
        let mut devices: Vec<_> = net.devices.iter().collect();
        devices.sort_by_key(|(_, d)| u32::from(d.last_ip));
        for (mac, d) in devices {
            println!(
                "  {:<15}  {:<28}  {}  seen {} time{}, last on {}",
                d.last_ip.to_string(),
                d.display_name(),
                mac,
                d.times_seen,
                if d.times_seen == 1 { "" } else { "s" },
                history::format_time(d.last_seen)
            );
        }
        println!();
    }
    println!("Saved in {}", path.display());
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_progress_bar_fills_up() {
        assert_eq!(progress_bar(0, 100), format!("[{}]   0%", "-".repeat(30)));
        assert_eq!(
            progress_bar(50, 100),
            format!("[{}{}]  50%", "#".repeat(15), "-".repeat(15))
        );
        assert_eq!(progress_bar(100, 100), format!("[{}] 100%", "#".repeat(30)));
        assert_eq!(progress_bar(0, 0), format!("[{}] 100%", "#".repeat(30)));
    }

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
