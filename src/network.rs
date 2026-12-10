//! Finding out which network this computer is on.
//!
//! A computer can have several network adapters: Wi-Fi, an Ethernet port,
//! and often invisible virtual ones made by VPNs or virtual-machine software.
//! The operating system knows which one it uses to reach the internet (the
//! *default* one), what IP address that adapter got, how big its network is
//! (the prefix length, see `subnet.rs`), and where the router is. The `netdev`
//! library asks the system for all of that, without needing admin rights.

use std::net::Ipv4Addr;

use crate::arp::MacAddr;
use crate::error::ScanError;
use crate::subnet;

/// One network adapter and the network it's connected to.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LocalNetwork {
    /// The system's name for the adapter. On Windows this is a long ID, so
    /// we also keep the friendly name ("Wi-Fi", "Ethernet") when there is one.
    pub adapter: String,
    pub friendly_name: Option<String>,
    /// This computer's own address on that network.
    pub my_ip: Ipv4Addr,
    pub prefix_len: u8,
    pub my_mac: Option<MacAddr>,
    /// The router: where traffic for the internet goes.
    pub gateway: Option<Ipv4Addr>,
}

impl LocalNetwork {
    /// The name to show people: the friendly one if we have it.
    pub fn display_name(&self) -> &str {
        self.friendly_name.as_deref().unwrap_or(&self.adapter)
    }
}

/// The network this computer uses to reach the internet.
pub fn default_network() -> Result<LocalNetwork, ScanError> {
    let iface = netdev::get_default_interface().map_err(|why| {
        ScanError::NoNetwork(format!(
            "couldn't find this computer's main network connection ({why}). \
             Are you connected to Wi-Fi or Ethernet?"
        ))
    })?;
    from_interface(&iface).ok_or_else(|| {
        ScanError::NoNetwork(
            "this computer's main connection has no private IPv4 address, so there's \
             no home network to scan. Try `netscan --list-networks`."
                .into(),
        )
    })
}

/// Every adapter that's switched on and has a private IPv4 address.
pub fn all_networks() -> Vec<LocalNetwork> {
    netdev::get_interfaces()
        .iter()
        .filter(|iface| iface.is_up() && !iface.is_loopback())
        .filter_map(from_interface)
        .collect()
}

/// Finds an adapter by its name or friendly name, ignoring upper/lower case.
pub fn network_named(name: &str) -> Result<LocalNetwork, ScanError> {
    all_networks()
        .into_iter()
        .find(|n| {
            n.adapter.eq_ignore_ascii_case(name)
                || n.friendly_name
                    .as_deref()
                    .is_some_and(|f| f.eq_ignore_ascii_case(name))
        })
        .ok_or_else(|| {
            ScanError::NoNetwork(format!(
                "no connected adapter called '{name}'. `netscan --list-networks` shows the names."
            ))
        })
}

/// Pulls what we need out of netdev's description of an adapter. Returns
/// nothing if the adapter has no private IPv4 address.
fn from_interface(iface: &netdev::Interface) -> Option<LocalNetwork> {
    let net = iface.ipv4.iter().find(|n| subnet::is_private(n.addr()))?;
    let gateway = iface.gateway.as_ref().and_then(|g| g.ipv4.first().copied());
    let my_mac = iface
        .mac_addr
        .map(|m| MacAddr(m.octets()))
        .filter(|m| !m.is_zero());
    Some(LocalNetwork {
        adapter: iface.name.clone(),
        friendly_name: iface.friendly_name.clone(),
        my_ip: net.addr(),
        prefix_len: net.prefix_len(),
        my_mac,
        gateway,
    })
}
