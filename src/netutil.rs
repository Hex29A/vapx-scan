//! Local network utility functions. Ported from Go `internal/netutil`.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

/// Returns the IPv4 subnets of all up, non-loopback, physical-looking network
/// interfaces. For subnets larger than /24 the prefix is narrowed to the /24
/// around the host's IP to keep scan times practical.
///
/// Virtual interfaces (container bridges, veth pairs, VPN overlays), /32
/// point-to-point addresses and CGNAT (100.64.0.0/10) addresses are skipped:
/// they never hold LAN cameras and only make the scan slower.
///
/// Note: unlike the Go version, `if-addrs` does not expose carrier (RUNNING)
/// state, so we filter loopback and link-local (169.254/16) addresses instead.
pub fn local_subnets() -> Vec<Ipv4Net> {
    let ifaces = match if_addrs::get_if_addrs() {
        Ok(i) => i,
        Err(_) => return Vec::new(),
    };

    let entries: Vec<(String, Ipv4Addr, Ipv4Addr)> = ifaces
        .into_iter()
        .filter(|i| !i.is_loopback())
        .filter_map(|i| match i.addr {
            if_addrs::IfAddr::V4(v4) => Some((i.name, v4.ip, v4.netmask)),
            _ => None,
        })
        .collect();
    select_subnets(&entries)
}

/// Interface name prefixes that denote virtual interfaces.
const VIRTUAL_PREFIXES: &[&str] = &[
    "docker",
    "br-",
    "veth",
    "virbr",
    "tailscale",
    "zt",
    "cni",
    "flannel",
    "cali",
    "kube",
    "lxc",
    "lxd",
    "podman",
    "vmnet",
    "vboxnet",
];

fn is_virtual_iface(name: &str) -> bool {
    VIRTUAL_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// 100.64.0.0/10 (carrier-grade NAT, also used by Tailscale).
fn is_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

/// Pure selection logic behind [`local_subnets`]: takes (interface name, IP,
/// netmask) triples and returns the deduplicated prefixes worth scanning.
fn select_subnets(entries: &[(String, Ipv4Addr, Ipv4Addr)]) -> Vec<Ipv4Net> {
    let mut seen: BTreeSet<Ipv4Net> = BTreeSet::new();
    let mut prefixes = Vec::new();

    for (name, ip, netmask) in entries {
        let ip = *ip;
        if is_virtual_iface(name) || ip.is_link_local() || is_cgnat(ip) {
            continue;
        }

        let prefix_len = netmask_to_prefix(*netmask);
        // A /32 has no neighbours to scan.
        if prefix_len >= 32 {
            continue;
        }

        let net = match Ipv4Net::new(ip, prefix_len) {
            Ok(n) => n,
            Err(_) => continue,
        };
        let mut prefix = net.trunc();

        // For subnets larger than /24, narrow to the /24 around the host IP.
        if prefix_len < 24 {
            if let Ok(n) = Ipv4Net::new(ip, 24) {
                prefix = n.trunc();
            }
        }

        if seen.insert(prefix) {
            prefixes.push(prefix);
        }
    }

    prefixes
}

/// Converts a dotted IPv4 netmask to a prefix length (number of leading ones).
fn netmask_to_prefix(mask: Ipv4Addr) -> u8 {
    u32::from(mask).count_ones() as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netmask_conversion() {
        assert_eq!(netmask_to_prefix(Ipv4Addr::new(255, 255, 255, 0)), 24);
        assert_eq!(netmask_to_prefix(Ipv4Addr::new(255, 255, 0, 0)), 16);
        assert_eq!(netmask_to_prefix(Ipv4Addr::new(255, 255, 255, 252)), 30);
        assert_eq!(netmask_to_prefix(Ipv4Addr::new(0, 0, 0, 0)), 0);
    }

    fn e(name: &str, ip: [u8; 4], mask: [u8; 4]) -> (String, Ipv4Addr, Ipv4Addr) {
        (name.to_string(), Ipv4Addr::from(ip), Ipv4Addr::from(mask))
    }

    #[test]
    fn skips_virtual_cgnat_and_host_routes() {
        let m24 = [255, 255, 255, 0];
        let m16 = [255, 255, 0, 0];
        let entries = vec![
            e("ens18", [192, 0, 2, 5], m24),
            e("tailscale0", [100, 64, 0, 1], [255, 255, 255, 255]),
            e("docker0", [198, 51, 100, 1], m16),
            e("br-0123456789ab", [198, 51, 100, 2], m16),
            e("veth1234", [198, 51, 100, 3], m24),
            // CGNAT address on an otherwise ordinary interface name.
            e("wwan0", [100, 64, 1, 2], m24),
            // /32 on a physical interface.
            e("eth1", [203, 0, 113, 9], [255, 255, 255, 255]),
            e("eth0", [169, 254, 1, 1], m16),
        ];
        let got = select_subnets(&entries);
        assert_eq!(got, vec!["192.0.2.0/24".parse::<Ipv4Net>().unwrap()]);
    }

    #[test]
    fn narrows_large_prefix_and_dedups() {
        let entries = vec![
            e("eth0", [198, 51, 100, 3], [255, 0, 0, 0]),
            e("eth0", [198, 51, 100, 4], [255, 255, 255, 0]),
            e("wlan0", [203, 0, 113, 9], [255, 255, 255, 0]),
        ];
        let got = select_subnets(&entries);
        assert_eq!(
            got,
            vec![
                "198.51.100.0/24".parse::<Ipv4Net>().unwrap(),
                "203.0.113.0/24".parse::<Ipv4Net>().unwrap()
            ]
        );
    }

    #[test]
    fn cgnat_range_bounds() {
        assert!(is_cgnat(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_cgnat(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!is_cgnat(Ipv4Addr::new(100, 63, 0, 1)));
        assert!(!is_cgnat(Ipv4Addr::new(100, 128, 0, 1)));
    }

    #[test]
    fn local_subnets_does_not_panic() {
        // Smoke test: must not panic regardless of host configuration.
        let _ = local_subnets();
    }
}
