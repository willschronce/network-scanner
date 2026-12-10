# netscan

[![Build and test](https://github.com/willschronce/network-scanner/actions/workflows/build.yml/badge.svg)](https://github.com/willschronce/network-scanner/actions/workflows/build.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A command-line tool that lists the devices on your home network, identifies
who made each one, and checks them for open ports, flagging services that
deserve a second look, such as an unencrypted Telnet login on an old camera.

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

  192.168.1.23     this PC (DESKTOP-4F2K)      Intel Corporate           10:20:30:40:50:60
                   open: 135 MS-RPC, 139 NetBIOS, 445 SMB

  192.168.1.40     My-iPhone                                             3a:1f:00:aa:bb:cc
                   uses a private Wi-Fi address, so probably a phone, tablet or laptop
                   open: 62078 iPhone sync

  192.168.1.50     unknown device                                        00:12:34:56:78:9a
                   open: 23 Telnet, 554 RTSP

Worth a look (2):
  ! 192.168.1.50 port 23 (Telnet): Old remote login with no encryption at all. Should almost never be open.
  ! 192.168.1.50 port 554 (RTSP): A camera's video stream. Check that it asks for a password.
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
6. **Resolve names and report.** Reverse-resolve hostnames in parallel, merge
   all sources into one record per device, describe each open port and flag
   risky ones. (`src/names.rs`, `src/report.rs`)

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
  MAC, so the same device can appear new over time. netscan detects these and
  labels them.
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

40 automated tests cover subnet math and the safety rules, port-list
parsing, ARP table parsing for Windows, macOS and Linux output formats, maker
lookup and name shortening, report generation, real TCP probes against listeners on localhost, and the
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

- Save scans and report changes, such as a device never seen before.
- A small desktop or web front end for the results.

## License

netscan is free and open-source software, released under the
[MIT License](LICENSE). You may use, copy, modify and share it, including
in your own projects.
