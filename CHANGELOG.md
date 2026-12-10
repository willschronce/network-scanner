# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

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

[0.2.0]: https://github.com/willschronce/network-scanner/releases/tag/v0.2.0
[0.1.0]: https://github.com/willschronce/network-scanner/releases/tag/v0.1.0
