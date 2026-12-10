//! Tests that run the real `netscan` program the way you would in
//! PowerShell. They stick to cases that never send anything on the network.

use std::process::{Command, Output};

/// Runs `netscan` with the given words after it.
fn netscan(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_netscan"))
        .args(args)
        .output()
        .expect("the netscan program runs")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_mentions_the_permission_rule() {
    let out = netscan(&["--help"]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Only scan networks you own"));
}

#[test]
fn public_addresses_are_refused() {
    let out = netscan(&["--target", "8.8.8.0/24", "--no-names"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("isn't a private home-network range"));
}

#[test]
fn huge_ranges_are_refused() {
    let out = netscan(&["--target", "10.0.0.0/16", "--no-names"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("more than the 1024"));
}

#[test]
fn bad_port_lists_are_refused() {
    let out = netscan(&["--target", "192.168.1.1", "--ports", "99999"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("not a port number"));
}

#[test]
fn listing_networks_works_without_scanning() {
    let out = netscan(&["--list-networks"]);
    assert!(out.status.success(), "{}", stderr(&out));
}
