# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-10

### Added

- Results page: each scan is saved as a self-contained HTML report in
  `Documents\netscan` (or the folder given with `--output`) and opened in
  the default browser. It has a summary, findings, changes since the last
  scan, a sortable and searchable device table, and a port glossary.
- Change detection: devices that are new, gone or moved, and ports that
  opened or closed since the previous scan of the same network.
- Device types: a best guess at what each device is, from its open ports,
  name and maker.
- `netscan label MAC "Name"` to give a device your own name, and
  `netscan devices` to list remembered devices.
- Options `--output`, `--no-open`, `--no-report` and `--text`.
- Project roadmap in `docs/ROADMAP.md`.

### Changed

- The console shows a progress bar and a short summary; the full listing
  moved to the results page (or `--text`).
- The memory file is now format version 2, adding scan counts, open ports
  and your own names. Version 1 files load without changes.
- JSON output gains `version`, `scanned_at`, each device's `kind` and
  `nickname`, and change details under `history`.

## [0.3.0] - 2026-12-10

### Added

- Findings: after each scan, netscan lists anything suspicious with a
  severity (high, medium or low), an explanation and advice. Checks cover a
  device answering with the router's MAC address (a sign of ARP spoofing),
  risky open services, one MAC address on several IP addresses, and MAC
  addresses no manufacturer owns.
- Known devices: the MAC addresses found are saved to a JSON file in the
  user's app-data folder, one list per network, and later scans flag any
  device not seen before. `--no-history` turns this off.
- MIT License.

### Changed

- The "Worth a look" list is replaced by the findings section. JSON output
  gains `findings` and, unless `--no-history` is used, `history`.

## [0.2.0] - 2026-12-10

### Added

- Hardware maker lookup: each device's MAC address is matched against the
  IEEE registry (bundled, works offline) and the maker is shown in the report
  and in `--json` output as `maker`.
- Formatting and lint checks (`cargo fmt`, `cargo clippy`) in CI.
- Package metadata: repository, keywords, categories and minimum Rust version.

## [0.1.0] - 2026-12-10

### Added

- Device discovery on the local IPv4 network using TCP connect probes and the
  operating system's ARP cache, with no administrator rights required.
- Open-port detection on 25 common home-network ports, with plain-language
  descriptions and flags for risky services.
- Safety rules: private address ranges only, at most 1,024 addresses, and
  automatic narrowing on networks larger than a /24.
- Hostname lookup, randomized-MAC detection, text and JSON output.
- Single self-contained `netscan.exe` for Windows, published by CI.

[0.4.0]: https://github.com/willschronce/network-scanner/releases/tag/v0.4.0
[0.3.0]: https://github.com/willschronce/network-scanner/releases/tag/v0.3.0
[0.2.0]: https://github.com/willschronce/network-scanner/releases/tag/v0.2.0
[0.1.0]: https://github.com/willschronce/network-scanner/releases/tag/v0.1.0
