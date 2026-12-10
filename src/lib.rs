//! # netscan: see what's on your home network
//!
//! Start here. This file explains the big picture and ties the pieces
//! together; each piece lives in its own file.
//!
//! A scan happens in five steps:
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
//!    hardware (MAC) address. Then we ask for device names (`names.rs`).
//! 5. **Write the report** (`report.rs`). One entry per device, with open
//!    ports explained and the risky ones flagged.
//!
//! None of this needs admin rights: it only uses normal connections, the
//! kind a web browser makes, and reads lists the system already keeps.

pub mod arp;
pub mod error;
pub mod names;
pub mod network;
pub mod ports;
pub mod probe;
pub mod subnet;
