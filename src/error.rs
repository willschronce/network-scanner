//! The things that can go wrong, each with a message a person can act on.

use std::fmt;

#[derive(Debug)]
pub enum ScanError {
    /// The address or range typed after `--target` couldn't be understood.
    BadTarget(String),
    /// The range includes addresses out on the public internet.
    NotPrivate(String),
    /// The range has more addresses than a home network would.
    TooBig { subnet: String, hosts: u64 },
    /// The `--ports` list couldn't be understood.
    BadPorts(String),
    /// We couldn't work out which network this computer is on.
    NoNetwork(String),
    /// Something went wrong with netscan's memory of earlier scans, or a
    /// `netscan label` request couldn't be carried out.
    Memory(String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::BadTarget(why) => write!(f, "{why}"),
            ScanError::NotPrivate(subnet) => write!(
                f,
                "{subnet} isn't a private home-network range. To keep it from ever touching \
                 the internet, this tool only scans private addresses \
                 (10.x, 172.16-31.x, 192.168.x, 169.254.x)."
            ),
            ScanError::TooBig { subnet, hosts } => write!(
                f,
                "{subnet} has {hosts} addresses, more than the {} this tool allows. \
                 A home network is usually a /24 (254 addresses).",
                crate::subnet::MAX_HOSTS
            ),
            ScanError::BadPorts(why) => write!(f, "{why}"),
            ScanError::NoNetwork(why) => write!(f, "{why}"),
            ScanError::Memory(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for ScanError {}
