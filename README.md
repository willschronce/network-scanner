# netscan

[![Build and test](https://github.com/willschronce/network-scanner/actions/workflows/build.yml/badge.svg)](https://github.com/willschronce/network-scanner/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A free, open-source tool that lists every device on your home network,
works out what each one is and who made it, and flags anything suspicious:
a device impersonating your router, risky services such as an unencrypted
Telnet login on an old camera, hardware addresses no manufacturer owns, and
devices that weren't there the last time you scanned.

Each scan is saved as a results page that opens in your browser, and
netscan remembers your network between scans, so it can tell you what
changed.

Written in Rust. Runs on Windows and Linux as a single executable, and needs
no administrator rights. macOS support is included but not yet tested in CI.

## Download

**Windows:** download
[netscan.exe](https://github.com/willschronce/network-scanner/releases/latest/download/netscan.exe)
from the [latest release](https://github.com/willschronce/network-scanner/releases/latest)
and double-click it. The scan takes 10 to 30 seconds. The results open in
your browser and are saved in `Documents\netscan`, one page per scan.
Nothing to install.

Because the executable isn't code-signed, Windows SmartScreen may show
"Windows protected your PC" the first time. Choose **More info**, then
**Run anyway**.

**macOS and Linux:** build from source (see [Building from source](#building-from-source)).

## What you get

**A results page** for every scan, saved as a single HTML file and opened in
your default browser:

- **Summary:** how many devices, how many findings by severity, how many are
  new since the last scan.
- **Findings:** each suspicious thing, what it means and what to do about it.
- **Changes since the last scan:** devices that joined, left or moved to a
  new address, and ports that opened or closed.
- **Devices:** a sortable, searchable table with each device's type, name,
  address, maker, hardware address and open ports.
- **What the open ports mean:** a plain-language glossary.

The page works offline, loads nothing from the internet, and can be kept or
shared as a record.

**A short summary in the console:**

```
netscan 0.4.0: scanning 192.168.1.0/24 (254 addresses, 25 ports)
  [##############################] 100% done

Found 5 devices on 192.168.1.0/24 in 14.2 seconds.
Findings: 1 high, 2 medium, 1 low
  HIGH    192.168.1.50     Telnet is open (port 23)
  MEDIUM  192.168.1.50     RTSP is open (port 554)
  MEDIUM  192.168.1.50     New since your last scan
  LOW     192.168.1.50     Hardware address not registered to any maker
Changes since the last scan: 1 new, 0 gone, 0 moved, 0 ports opened, 0 closed.

Full report: C:\Users\you\Documents\netscan\netscan-2026-12-10-1528.html
Opening it in your browser.
```

*(Illustrative output; addresses are made up.)* Use `--text` for the full
listing in the console instead.

## Responsible use

Only scan networks you own or have explicit permission to scan. Scanning
other networks, including school, work or public Wi-Fi, can violate their
policies and, in some places, the law.

netscan enforces this in code:

- Only **private** IPv4 ranges are accepted (10.0.0.0/8, 172.16.0.0/12,
  192.168.0.0/16 and 169.254.0.0/16). Public addresses are refused, including
  ones passed with `--target`.
- At most **1,024 addresses** per scan. A typical home network has 254.
- If the local network is larger than a /24, as is common on campus and
  office networks, only the /24 around this computer is scanned, with a
  notice.
- Only a short list of ports is probed, and no data is ever sent.

## How it works

1. **Find the local network.** Ask the operating system which adapter holds
   the default route, its IPv4 address and prefix length, and the gateway.
   (`src/network.rs`, `src/subnet.rs`)
2. **Validate the target** against the private-only and size rules above.
3. **Probe ports.** Attempt a TCP connection to 25 common ports on every
   address, 256 at a time, with a 500 ms timeout. A completed handshake means
   the port is open. (`src/probe.rs`, `src/ports.rs`)
4. **Read the ARP table.** Each connection attempt makes the OS resolve the
   target's MAC address with ARP, and hosts answer ARP even when their
   firewall drops every port. Reading the OS's ARP cache afterwards reveals
   those otherwise silent devices and their MAC addresses. (`src/arp.rs`)
5. **Identify makers.** Look up the first three bytes of each MAC address in
   the IEEE's registry of address blocks, bundled at build time, to name the
   hardware manufacturer. (`src/maker.rs`)
6. **Resolve names and guess types.** Reverse-resolve hostnames in parallel,
   merge all sources into one record per device, and guess each device's
   type from its open ports, name and maker. (`src/names.rs`,
   `src/report.rs`, `src/kind.rs`)
7. **Compare with memory.** Load the saved history of this network, work out
   what changed, apply your own device names, and save the update.
   (`src/history.rs`)
8. **Look for anything suspicious.** Run the checks described below and give
   each finding a severity, an explanation and advice. (`src/findings.rs`)
9. **Report.** Print a summary, write the results page and open it.
   (`src/html.rs`, `src/output.rs`)

### What netscan flags

| Severity | Finding | Why it matters |
| --- | --- | --- |
| High | A device answering with the router's MAC address | The classic sign of ARP spoofing, where one machine intercepts everyone's traffic. Some Wi-Fi extenders do this harmlessly. |
| High | Telnet open | A full remote login with no encryption. |
| Medium | FTP, RTSP, MQTT, MySQL, RDP or VNC open | Services that send passwords in plain text, often have weak or default passwords, or are common attack targets. |
| Medium | A device new since the last scan | Could be a guest, a new gadget, or someone on your Wi-Fi who shouldn't be. |
| Low | One MAC address on several IP addresses | Normal behind a Wi-Fi extender; otherwise a device may be claiming addresses that aren't its own. |
| Low | A MAC address no manufacturer owns | The address may be made up. Virtual machines and some low-cost devices also do this. |

A finding is a prompt to check, not proof of an attack.

### Memory

netscan keeps a small JSON file on your computer with what it has seen on
each network: every device's hardware address, last IP address, name, maker,
open ports, when it was first and last seen and how many scans it appeared
in, plus any name you gave it.

- Windows: `%LOCALAPPDATA%\netscan\known-devices.json`
- macOS: `~/Library/Application Support/netscan/known-devices.json`
- Linux: `~/.local/share/netscan/known-devices.json`

Each network is kept separately, keyed by the router's hardware address. The
first scan of a network records it without flagging anything; later scans
report what changed. Give a device your own name, shown in every future
report, with:

```
netscan label a4:2b:b0:11:22:33 "Living room TV"
```

`netscan devices` lists everything remembered. The file never leaves your
computer; delete it to start over, or pass `--no-history` to skip memory for
a scan.

### Why no administrator rights?

Scanners such as nmap craft raw packets, which requires administrator rights
and, on Windows, a packet-capture driver. netscan uses only ordinary TCP
connections and the OS's existing ARP cache, so any user can run it. The
trade-offs are speed and scope: it's slower than a raw SYN scan and covers
TCP only.

## Usage

```
netscan                          scan, save the results page and open it
netscan --list-networks          list network adapters without scanning
netscan --network "Ethernet"     scan a specific adapter's network
netscan --target 192.168.1.40    probe a single device
netscan --target 192.168.1.0/24  scan a chosen private range
netscan --ports 22,80,8000-8100  probe a custom port list
netscan --output D:\scans        save the results page somewhere else
netscan --no-open                save the results page without opening it
netscan --no-report              show the summary only; save no page
netscan --text                   print the full report in the console
netscan --json                   machine-readable JSON on standard output
netscan --no-names               skip hostname lookups
netscan --no-history             don't use or update netscan's memory
netscan --timeout-ms 1000        wait longer for slow devices

netscan label MAC "Name"         give a device your own name
netscan label MAC --clear        remove that name
netscan devices                  list remembered devices
netscan --help                   full option reference
```

## Limitations

- **No open ports is not the same as secure.** It only means nothing answered
  on the probed ports during the scan.
- **Sleeping devices can be missed.** Phones and IoT devices often doze;
  running a second scan usually finds more.
- **Hostnames depend on the router** and are often unavailable.
- **Device types are guesses.** They come from open ports, names and makers,
  and are labelled as guesses. Your own names always take priority.
- **Randomized MAC addresses.** Phones and laptops use a per-network random
  MAC. Most keep it fixed for each network, but some change it periodically,
  so the same phone can occasionally be flagged as new. netscan detects these
  addresses and labels them.
- **Makers are hardware makers.** The IEEE registry names the company that
  registered the address block, often the Wi-Fi chip vendor (for example
  Espressif or Murata) rather than the brand on the device.
- **IPv4 and TCP only.** No IPv6 or UDP.
- **Closed ports on Windows.** Windows retries a refused connection for about
  two seconds, longer than the default timeout, so closed ports read as
  unanswered. Device discovery is unaffected because it relies on ARP.

## Building from source

Requires [Rust](https://rustup.rs) 1.85 or newer.

```
git clone https://github.com/willschronce/network-scanner
cd network-scanner
cargo test               # run the test suite
cargo run -- --help      # run from source
cargo build --release    # build target/release/netscan (netscan.exe on Windows)
```

On Windows the release build links the C runtime statically
(`.cargo/config.toml`), so `netscan.exe` runs on any 64-bit Windows 10 or 11
machine without extra installs.

## Testing

75 automated tests cover subnet math and the safety rules, port-list
parsing, ARP table parsing for Windows, macOS and Linux output formats, maker
lookup, device-type guessing, every suspicious-device check, the memory file
and change detection, the results page (including HTML escaping of
untrusted device names), real TCP probes against listeners on localhost,
and the command-line interface. GitHub Actions runs them on Windows and Linux for
every push, along with `cargo fmt` and `cargo clippy` checks. When the version in `Cargo.toml` changes, the workflow builds
`netscan.exe` and publishes it as a new release.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Project structure

```
network-scanner/
├── Cargo.toml              package manifest and release build settings
├── CHANGELOG.md            notable changes in each release
├── LICENSE                 MIT licence
├── docs/ROADMAP.md         planned features and project limits
├── .cargo/config.toml      static C runtime for the Windows build
├── .github/workflows/      CI: lint, test on Windows and Linux, release netscan.exe
├── src/
│   ├── main.rs             command-line interface and progress output
│   ├── lib.rs              overview and the end-to-end scan
│   ├── network.rs          local adapter, address and gateway detection
│   ├── subnet.rs           subnet math and the private-only, size-limit rules
│   ├── probe.rs            parallel TCP connect probing
│   ├── ports.rs            the default port list, descriptions and risk levels
│   ├── arp.rs              cross-platform ARP table parsing
│   ├── maker.rs            hardware maker lookup from the IEEE registry
│   ├── names.rs            reverse DNS lookups with a deadline
│   ├── kind.rs             device-type guessing
│   ├── findings.rs         suspicious-device checks, severities and advice
│   ├── history.rs          netscan's memory and change detection
│   ├── report.rs           merging results; console, text and JSON output
│   ├── html.rs             the self-contained results page
│   ├── output.rs           saving and opening the results page
│   └── error.rs            error types with actionable messages
└── tests/
    ├── probe_tests.rs      real connections, to localhost only
    └── cli_tests.rs        runs the compiled binary
```

## Acknowledgements

Manufacturer data comes from the IEEE Registration Authority's public MA-L,
MA-M, MA-S, CID and IAB registries, via the
[oui-data](https://crates.io/crates/oui-data) crate.

## Roadmap

Planned next: identifying devices by model through mDNS and UPnP, a watch
mode that notifies you when a new device joins, router-specific checks, and
a desktop app. See [docs/ROADMAP.md](docs/ROADMAP.md) for the full plan and
the limits the project keeps on purpose.

## License

netscan is free and open-source software, released under the
[MIT License](LICENSE). You may use, copy, modify and share it, including
in your own projects.
