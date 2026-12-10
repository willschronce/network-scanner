# netscan

[![Build and test](https://github.com/willschronce/network-scanner/actions/workflows/build.yml/badge.svg)](https://github.com/willschronce/network-scanner/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A free, open-source tool that lists every device on your home network,
identifies who made each one, and flags anything suspicious: a device
impersonating your router, risky services such as an unencrypted Telnet
login on an old camera, hardware addresses no manufacturer owns, and devices
that weren't there the last time you scanned.

Written in Rust. Runs on Windows and Linux as a single executable, and needs
no administrator rights. macOS support is included but not yet tested in CI.

## Download

**Windows:** download
[netscan.exe](https://github.com/willschronce/network-scanner/releases/latest/download/netscan.exe)
from the [latest release](https://github.com/willschronce/network-scanner/releases/latest)
and double-click it. The scan takes 10 to 30 seconds, and the window stays
open until you press Enter. Nothing to install.

Because the executable isn't code-signed, Windows SmartScreen may show
"Windows protected your PC" the first time. Choose **More info**, then
**Run anyway**.

**macOS and Linux:** build from source (see [Building from source](#building-from-source)).

## Example

```
Network scan of 192.168.1.0/24
From this PC (192.168.1.23) on "Wi-Fi"
Checked 254 addresses on 25 ports in 14.2 seconds.

Found 4 devices:

  192.168.1.1      router                      TP-LINK                   a4:2b:b0:11:22:33
                   open: 53 DNS, 80 HTTP, 443 HTTPS

  192.168.1.23     this PC (DESKTOP-4F2K)      Intel Corporate           8c:8d:28:40:50:60
                   open: 135 MS-RPC, 139 NetBIOS, 445 SMB

  192.168.1.40     My-iPhone                                             3a:1f:00:aa:bb:cc
                   uses a private Wi-Fi address, so probably a phone, tablet or laptop
                   open: 62078 iPhone sync

  192.168.1.50     unknown device                                        0c:ff:ff:56:78:9a
                   open: 23 Telnet, 554 RTSP

Compared with 3 devices remembered from earlier scans: 1 new.

Findings: 1 high, 2 medium, 1 low

  HIGH    192.168.1.50     Telnet is open (port 23)
          Old remote login with no encryption at all. Should almost never be
          open.
          What to do: Turn Telnet off in the device's settings and update its
          firmware. If it can't be turned off, consider replacing the device.

  MEDIUM  192.168.1.50     RTSP is open (port 554)
          A camera's video stream. Check that it asks for a password.
          What to do: Make sure the camera requires a password, and change it
          from the factory default.

  MEDIUM  192.168.1.50     New since your last scan
          This is a device with no name or known maker, and it wasn't here the
          last time you scanned.
          What to do: If you recognize it, there's nothing to do; it'll be
          remembered from now on. If not, check your router's list of connected
          devices and consider changing your Wi-Fi password.

  LOW     192.168.1.50     Hardware address not registered to any maker
          The first half of 0c:ff:ff:56:78:9a isn't in the IEEE registry of
          manufacturers, so the address may be made up. Virtual machines and
          some low-cost devices also do this.
          What to do: If you don't recognize this device, look for it in your
          router's list of connected devices.
...
```

*(Illustrative output; addresses are made up.)*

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
6. **Resolve names.** Reverse-resolve hostnames in parallel and merge all
   sources into one record per device. (`src/names.rs`, `src/report.rs`)
7. **Look for anything suspicious.** Run the checks described below, compare
   the device list with the one saved after the previous scan, and print
   each finding with a severity, an explanation and advice.
   (`src/findings.rs`, `src/history.rs`)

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

### Known devices

To spot new devices, netscan saves the MAC addresses it finds, with their
last IP address, name and maker, to a small JSON file on your computer:

- Windows: `%LOCALAPPDATA%\netscan\known-devices.json`
- macOS: `~/Library/Application Support/netscan/known-devices.json`
- Linux: `~/.local/share/netscan/known-devices.json`

Each network is kept separately, keyed by the router's MAC address. The
first scan of a network records it without flagging anything. The file never
leaves your computer; delete it to start over, or pass `--no-history` to
skip this feature.

### Why no administrator rights?

Scanners such as nmap craft raw packets, which requires administrator rights
and, on Windows, a packet-capture driver. netscan uses only ordinary TCP
connections and the OS's existing ARP cache, so any user can run it. The
trade-offs are speed and scope: it's slower than a raw SYN scan and covers
TCP only.

## Usage

```
netscan                          scan the network this computer is on
netscan --list-networks          list network adapters without scanning
netscan --network "Ethernet"     scan a specific adapter's network
netscan --target 192.168.1.40    probe a single device
netscan --target 192.168.1.0/24  scan a chosen private range
netscan --ports 22,80,8000-8100  probe a custom port list
netscan --json                   machine-readable JSON output
netscan --no-names               skip hostname lookups
netscan --no-history             don't save or compare known devices
netscan --timeout-ms 1000        wait longer for slow devices
netscan --help                   full option reference
```

## Limitations

- **No open ports is not the same as secure.** It only means nothing answered
  on the probed ports during the scan.
- **Sleeping devices can be missed.** Phones and IoT devices often doze;
  running a second scan usually finds more.
- **Hostnames depend on the router** and are often unavailable.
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

54 automated tests cover subnet math and the safety rules, port-list
parsing, ARP table parsing for Windows, macOS and Linux output formats, maker
lookup, every suspicious-device check, the known-devices file, report
generation, real TCP probes against listeners on localhost, and the
command-line interface. GitHub Actions runs them on Windows and Linux for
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
│   ├── findings.rs         suspicious-device checks, severities and advice
│   ├── history.rs          the known-devices file and new-device detection
│   ├── report.rs           merging results; text and JSON output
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

- Save a full report to a file (HTML or CSV) for sharing.
- Notice when the router's own MAC address changes between scans.
- A small desktop or web front end for the results.

## License

netscan is free and open-source software, released under the
[MIT License](LICENSE). You may use, copy, modify and share it, including
in your own projects.
