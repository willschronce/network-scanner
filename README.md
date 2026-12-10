# netscan: see what's on your home network

A small command-line tool that lists the devices on your own home network
(Wi-Fi or Ethernet) and checks each one for open ports, flagging the ones
worth a second look, like an old unencrypted Telnet login on a cheap camera.

It's written in Rust, runs on Windows, macOS and Linux, and **needs no admin
rights**: it only makes ordinary connections, the same kind a web browser
makes, and reads lists the operating system already keeps.

```
Network scan of 192.168.1.0/24
From this PC (192.168.1.23) on "Wi-Fi"
Checked 254 addresses on 25 ports in 14.2 seconds.

Found 4 devices:

  192.168.1.1      router                            a4:2b:b0:11:22:33
                   open: 53 DNS, 80 HTTP, 443 HTTPS

  192.168.1.23     this PC (DESKTOP-4F2K)            10:20:30:40:50:60
                   open: 135 MS-RPC, 139 NetBIOS, 445 SMB

  192.168.1.40     My-iPhone                      3a:1f:00:aa:bb:cc
                   uses a private Wi-Fi address, so probably a phone, tablet or laptop
                   open: 62078 iPhone sync

  192.168.1.50     unknown device                    00:12:34:56:78:9a
                   open: 23 Telnet, 554 RTSP

Worth a look (2):
  ! 192.168.1.50 port 23 (Telnet): Old remote login with no encryption at all. Should almost never be open.
  ! 192.168.1.50 port 554 (RTSP): A camera's video stream. Check that it asks for a password.
...
```

*(Example output with made-up addresses.)*

## Download and run (Windows)

1. Go to this repository's **Releases** page (on the right side of the main
   page) and download **netscan.exe**. It's a single file: no installer, no
   admin rights, nothing else needed.
2. **Double-click it.** A window opens, scans your network for 10 to 30
   seconds, shows the report and waits for you to press Enter.

   Or, for the options below, open PowerShell in the folder where it is and
   run `.\netscan.exe --help`.

Windows may show **"Windows protected your PC"** the first time, because the
file isn't signed with a paid certificate. Click **More info**, then **Run
anyway**. Only do that for a copy you downloaded from this repository's
Releases page.

To build it yourself instead: install Rust, then run `cargo build --release`.
The file appears at `target\release\netscan.exe`.

## Only scan networks you own

Use this on your own home network, or one you have clear permission to scan.
Scanning other people's networks, including school, work, dorm or cafe Wi-Fi,
can break their rules and in some places the law, even if you mean no harm.

The tool is built to stay on your own network:

- It only scans **private** addresses (10.x.x.x, 172.16-31.x.x, 192.168.x.x
  and 169.254.x.x), which home routers hand out and the internet never
  routes. Anything else is refused, even if you type it in.
- It scans **at most 1024 addresses**. A home network is 254.
- If the network you're on is bigger than a home network (common on campus
  and office Wi-Fi), it only looks at the 254 addresses around your PC and
  tells you so.
- It only knocks on a short list of ports and never sends any data.

## How it works

1. **Find your network.** Ask the operating system which adapter it uses to
   reach the internet, the address it got (like `192.168.1.23`) and the size
   of the network (like `/24`). See `src/network.rs` and `src/subnet.rs`.
2. **Check it's safe to scan.** Private addresses only, 1024 at most.
3. **Knock on doors.** Try to connect to 25 common ports on every address,
   256 at a time, waiting half a second for each. A connection means the port
   is **open**. See `src/probe.rs` and `src/ports.rs`.
4. **Read the ARP table.** Before your PC can knock on `192.168.1.40`, it
   asks the whole network "who has 192.168.1.40?", and every real device
   answers, *even one whose firewall ignores every port*. The operating
   system keeps those answers, with each device's hardware (MAC) address, in
   its ARP table, which any user can read. That's how quiet devices still show
   up. See `src/arp.rs`.
5. **Name and report.** Ask for device names, merge everything into one entry
   per device, explain each open port and flag the risky ones. See
   `src/names.rs` and `src/report.rs`.

## Does it need admin rights?

No. Tools like nmap send hand-made network packets, which needs admin rights
(and on Windows, an extra driver). netscan only uses normal connections and
reads the ARP table, which any user can do. The trade-off: it's a bit slower,
and it can only check TCP ports, not UDP.

## Using it

```
netscan                          scan the network this PC is on
netscan --list-networks          show this PC's adapters, no scan
netscan --network "Ethernet"     scan a specific adapter's network
netscan --target 192.168.1.40    check just one device
netscan --target 192.168.1.0/24  scan a range you choose (private only)
netscan --ports 22,80,8000-8100  check different ports
netscan --json                   print the result as JSON
netscan --no-names               skip name lookups
netscan --timeout-ms 1000        wait longer for slow devices
netscan --help                   everything above, explained
```

While you're working on the code, run it with `cargo run --` in front, like
`cargo run -- --list-networks`.

## What it can't tell you

- **"No open ports" doesn't mean safe.** It only means nothing answered on the
  ports checked, during the scan.
- **Sleeping devices may be missing.** Phones and smart plugs often doze and
  don't answer. Running it twice usually finds more.
- **Names depend on your router.** Many devices show as "unknown device".
- **Private Wi-Fi addresses.** Phones and laptops make up a random MAC address
  for each network, so the same phone can look new later. The tool spots
  these addresses and says so.
- **IPv4 and TCP only.** No IPv6, no UDP services.
- **On Windows, closed ports look like no answer.** Windows retries a refused
  connection for about two seconds before giving up, longer than the
  half-second wait. That doesn't hide devices, because the ARP table still
  finds them.

## What's in here

```
network-scanner/
├── Cargo.toml          the project's "recipe card": name and libraries used
├── .cargo/config.toml  bakes Windows' runtime into the .exe so it's one file
├── .github/workflows/  GitHub builds and tests on every push, and makes the .exe
├── src/
│   ├── main.rs         the `netscan` command: options, progress, printing
│   ├── lib.rs          start here: the big picture, and the scan from start to finish
│   ├── network.rs      finds this PC's adapters, address and router
│   ├── subnet.rs       subnet math and the "private only, 1024 max" safety rules
│   ├── probe.rs        knocking on ports, many at once
│   ├── ports.rs        the 25 ports checked, what each means, which are risky
│   ├── arp.rs          reading the system's ARP table on Windows, macOS and Linux
│   ├── names.rs        device name lookups
│   ├── report.rs       merging everything and printing the summary or JSON
│   └── error.rs        the things that can go wrong, with clear messages
└── tests/
    ├── probe_tests.rs  4 tests that open real connections, to this PC only
    └── cli_tests.rs    5 tests that run the real `netscan` program
```

Plus 27 small tests inside the `src` files themselves (for example, the ARP
table parser is tested on sample output from all three systems).

A good reading order: `src/lib.rs`, `src/subnet.rs`, `src/probe.rs`, then
`src/arp.rs`.

## Test it on your Windows PC

You already have Rust from the password manager, so this is quicker.
Do this at home, on your own Wi-Fi.

### Part 1: put the project on your PC

1. Download **network-scanner.zip** from Claude.
2. Right-click it and choose **Extract All**. The box that asks where shows
   a path ending in `Downloads\network-scanner`. Change `Downloads` to
   `Documents`, so it ends in `Documents\network-scanner`, then click
   **Extract**. You should end up with
   `Documents\network-scanner\Cargo.toml`.
3. Open PowerShell (Start menu, type *PowerShell*, press Enter) and go into
   that folder:
   ```
   cd $HOME\Documents\network-scanner
   ```

### Part 2: run the automated tests

```
cargo test
```

The first build downloads the libraries and takes a minute or two. Then look
for the lines starting with `test result: ok`. Three of them say `27 passed`,
`5 passed` and `4 passed`: that's **36 tests, 0 failed**. The others say
`0 passed`, which is fine. The order can change between runs.

### Part 3: try it by hand

1. See which networks your PC is on:
   ```
   cargo run -- --list-networks
   ```
   You should see your Wi-Fi (or Ethernet) adapter with an address like
   `192.168.1.23` and your router's address.

2. Scan your home network:
   ```
   cargo run
   ```
   A progress line counts up for about 10 to 30 seconds, then the report
   appears. Check that:
   - your **router** is in the list, labelled `router`;
   - **this PC** is in the list, labelled `this PC`;
   - your phone shows up (unlock it first so it's awake), probably with the
     "private Wi-Fi address" note.

   Windows shouldn't ask for admin rights or show a firewall pop-up, because
   the scan only makes outgoing connections. If a Windows Security pop-up
   does appear, you can click **Cancel**; the scan still works.

3. Check one device, like your router (use the address from step 1):
   ```
   cargo run -- --target 192.168.1.1
   ```

4. See the JSON version:
   ```
   cargo run -- --json
   ```

5. Check the safety rule refuses an internet address:
   ```
   cargo run -- --target 8.8.8.8
   ```
   It should say it isn't a private home-network range, and scan nothing.

If anything is flagged as worth a look on your own network, it's usually an
old smart-home gadget or a router setting. Look the device up and check
whether it has a firmware update or a setting to turn that service off.

## Ideas for later

- Look up each device's maker from the first half of its MAC address.
- Save each scan and show what's new since last time ("a device you've never
  seen joined your Wi-Fi").
- A small web page or desktop window for the results.
