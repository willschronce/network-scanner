//! Knocking on doors: trying to connect to each port of each address.
//!
//! We use the most ordinary kind of connection there is, the same one a web
//! browser opens (a *TCP connect*). That's why no admin rights are needed.
//! For every address and port we try to connect and wait a short time:
//!
//! - the connection succeeds: something is listening, the port is **open**;
//! - the device answers "nobody here": the port is **closed**, but at least we
//!   know a device exists at that address;
//! - nothing comes back in time: **no answer**. Either no device has that
//!   address, or its firewall silently ignores us.
//!
//! A home network scan is thousands of these knocks (254 addresses x 25
//! ports), and most of them end in waiting. So we run many knocks at the same
//! time on separate threads, which turns minutes into seconds.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// What one knock on one port found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortState {
    Open,
    Closed,
    NoAnswer,
}

/// Tries to connect to `port` on `addr`, giving up after `timeout`.
pub fn check_port(addr: Ipv4Addr, port: u16, timeout: Duration) -> PortState {
    let target = SocketAddr::from((addr, port));
    classify(TcpStream::connect_timeout(&target, timeout))
}

/// Turns the result of a connection attempt into a [`PortState`]. Dropping
/// the connection right away closes it politely; we never send any data.
pub fn classify(result: io::Result<TcpStream>) -> PortState {
    match result {
        Ok(_connection) => PortState::Open,
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => PortState::Closed,
        // Timed out, "host unreachable", and anything else.
        Err(_) => PortState::NoAnswer,
    }
}

/// What knocking on every chosen port of one address found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProbe {
    pub ip: Ipv4Addr,
    /// Ports where something is listening, smallest first.
    pub open_ports: Vec<u16>,
    /// True if any port answered at all (open or closed), which proves a
    /// device is there even if every port is closed.
    pub answered: bool,
}

/// Knocks on every port of every address, using up to `workers` threads at
/// once. `progress` counts finished knocks, so the caller can show progress.
/// Results come back in the same order as `hosts`.
pub fn scan_hosts(
    hosts: &[Ipv4Addr],
    ports: &[u16],
    timeout: Duration,
    workers: usize,
    progress: &AtomicUsize,
) -> Vec<HostProbe> {
    // One job per (address, port) pair.
    let jobs: Vec<(usize, Ipv4Addr, u16)> = hosts
        .iter()
        .enumerate()
        .flat_map(|(i, &ip)| ports.iter().map(move |&port| (i, ip, port)))
        .collect();

    let states = run_parallel(&jobs, workers, |&(_, ip, port)| {
        let state = check_port(ip, port, timeout);
        progress.fetch_add(1, Ordering::Relaxed);
        state
    });

    // Fold the individual knocks back into one summary per address.
    let mut probes: Vec<HostProbe> = hosts
        .iter()
        .map(|&ip| HostProbe {
            ip,
            open_ports: Vec::new(),
            answered: false,
        })
        .collect();
    for (&(i, _, port), state) in jobs.iter().zip(states) {
        match state {
            PortState::Open => {
                probes[i].open_ports.push(port);
                probes[i].answered = true;
            }
            PortState::Closed => probes[i].answered = true,
            PortState::NoAnswer => {}
        }
    }
    for probe in &mut probes {
        probe.open_ports.sort_unstable();
    }
    probes
}

/// Runs `work` on every item using up to `workers` threads, and returns the
/// results in the same order as the items.
///
/// How it works: the threads share a counter that says which item is next.
/// Each thread repeatedly takes the next number, does that item, and stores
/// the answer in that item's slot, until the counter runs past the end.
/// `thread::scope` waits for every thread to finish before returning.
pub fn run_parallel<T, R, F>(items: &[T], workers: usize, work: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let next = AtomicUsize::new(0);
    let slots: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    let workers = workers.clamp(1, items.len().max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let result = work(item);
                    slots.lock().unwrap()[i] = Some(result);
                }
            });
        }
    });

    slots
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|slot| slot.expect("every item was processed"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_means_closed_and_timeouts_mean_no_answer() {
        let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
        let timed_out = io::Error::from(io::ErrorKind::TimedOut);
        assert_eq!(classify(Err(refused)), PortState::Closed);
        assert_eq!(classify(Err(timed_out)), PortState::NoAnswer);
    }

    #[test]
    fn parallel_results_keep_their_order() {
        let items: Vec<u32> = (0..500).collect();
        let doubled = run_parallel(&items, 16, |&n| n * 2);
        assert_eq!(doubled, items.iter().map(|n| n * 2).collect::<Vec<_>>());
    }

    #[test]
    fn parallel_handles_an_empty_list() {
        let items: Vec<u32> = Vec::new();
        assert!(run_parallel(&items, 8, |&n| n).is_empty());
    }
}
