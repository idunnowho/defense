//! Reads the kernel's socket, ARP and routing tables from /proc.
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

pub const ESTABLISHED: u8 = 1;
pub const SYN_RECV: u8 = 3;
pub const LISTEN: u8 = 10;

#[derive(Clone, Debug)]
pub struct Socket {
    pub tcp: bool,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: u8,
    pub inode: u64,
}

impl Socket {
    pub fn exposed(&self) -> bool {
        !self.local.ip().is_loopback()
    }
    pub fn listening(&self) -> bool {
        // An unconnected UDP socket on a low port is a service; high ones are
        // almost always short-lived clients.
        if self.tcp { self.state == LISTEN } else { self.remote.port() == 0 && self.local.port() < 32768 }
    }
    pub fn outside(&self) -> bool {
        !self.remote.ip().is_loopback() && !self.remote.ip().is_unspecified()
    }
}

fn parse_addr(s: &str) -> Option<SocketAddr> {
    let (ip, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    // The kernel prints addresses as native-endian 32-bit words (little-endian
    // on every platform Parrot ships for).
    let word = |i: usize| u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16).ok().map(u32::to_le_bytes);
    let ip = match ip.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            Ipv6Addr::from(b).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

pub fn parse_table(text: &str, tcp: bool) -> Vec<Socket> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some(Socket {
                tcp,
                local: parse_addr(f.get(1)?)?,
                remote: parse_addr(f.get(2)?)?,
                state: u8::from_str_radix(f.get(3)?, 16).ok()?,
                inode: f.get(9)?.parse().ok()?,
            })
        })
        .collect()
}

/// `None` if the kernel tables could not be read at all.
pub fn sockets(root: &Path) -> Option<Vec<Socket>> {
    let mut out = parse_table(&fs::read_to_string(root.join("proc/net/tcp")).ok()?, true);
    for (f, tcp) in [("tcp6", true), ("udp", false), ("udp6", false)] {
        if let Ok(t) = fs::read_to_string(root.join("proc/net").join(f)) {
            out.extend(parse_table(&t, tcp));
        }
    }
    Some(out)
}

/// (ip, mac, interface) for every resolved neighbour.
pub fn arp(root: &Path) -> Vec<(String, String, String)> {
    fs::read_to_string(root.join("proc/net/arp"))
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let mac = f.get(3)?.to_lowercase();
            (mac != "00:00:00:00:00:00").then(|| Some((f[0].into(), mac, f.get(5)?.to_string())))?
        })
        .collect()
}

/// (gateway ip, interface) of the default routes.
pub fn gateways(root: &Path) -> Vec<(String, String)> {
    fs::read_to_string(root.join("proc/net/route"))
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let gw = u32::from_str_radix(f.get(2)?, 16).ok()?;
            (f[1] == "00000000" && gw != 0).then(|| (Ipv4Addr::from(gw.to_le_bytes()).to_string(), f[0].into()))
        })
        .collect()
}

/// Total TCP resets sent. Probing closed ports makes this climb quickly.
pub fn resets_sent(root: &Path) -> Option<u64> {
    let text = fs::read_to_string(root.join("proc/net/snmp")).ok()?;
    let mut tcp = text.lines().filter(|l| l.starts_with("Tcp:"));
    let i = tcp.next()?.split_whitespace().position(|h| h == "OutRsts")?;
    tcp.next()?.split_whitespace().nth(i)?.parse().ok()
}

/// Interfaces capturing all traffic on the wire.
pub fn promiscuous(root: &Path) -> Vec<String> {
    let Ok(dir) = fs::read_dir(root.join("sys/class/net")) else { return vec![] };
    dir.flatten()
        .filter(|e| {
            fs::read_to_string(e.path().join("flags"))
                .ok()
                .and_then(|f| u32::from_str_radix(f.trim().trim_start_matches("0x"), 16).ok())
                .is_some_and(|f| f & 0x100 != 0)
                // Bridge members are always promiscuous.
                && !e.path().join("master").exists()
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_kernel_addresses() {
        assert_eq!(parse_addr("0100007F:0016").unwrap().to_string(), "127.0.0.1:22");
        assert_eq!(parse_addr("00000000000000000000000001000000:0050").unwrap().to_string(), "[::1]:80");
        assert_eq!(parse_addr("0000000000000000FFFF00000100007F:0050").unwrap().to_string(), "127.0.0.1:80");
        assert!(parse_addr("zz:1").is_none());
    }
}
