# netscan roadmap

This document describes where netscan is headed: the features that would make
it the most useful home-network scanner a non-expert could run, the order they
are being built in, and the limits the project keeps on purpose.

## Goals

1. **One file, no setup.** Download `netscan.exe`, double-click, get answers.
   No installer, no administrator rights, no drivers.
2. **Answers, not data.** Every result says what it means and what to do,
   in plain language.
3. **Memory.** netscan remembers your network, so it can tell you what
   changed and which devices you haven't seen before.
4. **Private by design.** Nothing leaves your computer. No accounts, no
   telemetry, no cloud.
5. **Safe to run.** Only private ranges, gentle probing, and no actions that
   could disrupt a device.

## Non-goals

These are out of scope permanently, because they would make netscan unsafe to
hand to anyone:

- Password guessing or logging in to devices, even with default passwords.
- Exploiting vulnerabilities or sending malformed traffic.
- Scanning public internet addresses or networks larger than a home network.
- Uploading scan results anywhere.

## Phase 1: results and memory (version 0.4.0)

- **Results page.** Each scan is saved as a self-contained HTML report in
  `Documents\netscan` and opened in the browser automatically. The console
  shows progress and a short summary instead of the full listing.
- **Scan memory.** Every device's history is kept: first and last seen, how
  many scans it appeared in, its last address and open ports.
- **Changes since the last scan.** Devices that are new, devices that went
  offline, devices that moved to a new address, and ports that opened or
  closed.
- **Device types.** A best guess at what each device is (router, computer,
  phone or tablet, printer, camera, TV or streamer, smart-home device, media
  server) from its open ports, maker and name.
- **Your own names.** `netscan label <MAC> "Living room TV"` gives a device a
  name that appears in every future report and marks it as recognized.
- **Polish.** A progress bar, a findings summary in the console, and the full
  text report still available with `--text`.

## Phase 2: better identification

- **Local discovery protocols.** Ask devices to describe themselves through
  mDNS (Bonjour) and SSDP (UPnP), which often give a model name such as
  "HP LaserJet M110" or "Roku Ultra". Both use UDP multicast and need no
  administrator rights, but Windows Firewall may ask for permission the first
  time, so this will be opt-in until that experience is tested.
- **Web page titles.** For devices with a web page, read its title (often the
  product name). Opt-in, because it means sending a request to the device.
- **Port profiles.** `--profile quick | standard | thorough` to trade speed
  for coverage.

## Phase 3: watching

- **Watch mode.** `netscan --watch 15m` rescans on an interval and shows a
  Windows notification when a new device joins.
- **Scheduled scans.** Instructions, or a built-in helper, for running a scan
  daily with Task Scheduler.
- **Trends.** A per-device timeline in the report: when it is usually online.

## Phase 4: security depth

- **Router checks.** Whether the router's settings page is offered over
  plain HTTP, and whether common remote-management ports are open.
- **Known-issue hints.** When a device's model is identified, link to the
  maker's security advisories. Offline lookup only; nothing is sent.
- **Router address changes.** Warn when the router's hardware address
  changes between scans of the same network, which can mean a replaced router
  or an impersonation attempt.
- **IPv6.** Discover IPv6 neighbors as well as IPv4.

## Phase 5: distribution

- **Code signing**, so Windows SmartScreen stops warning on first run.
  This requires a paid certificate.
- **Package managers:** winget and Scoop manifests.
- **Desktop app:** a small graphical front end for people who never open a
  console.
