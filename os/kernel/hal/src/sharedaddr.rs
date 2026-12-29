// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! IPv4 addresses that very many unrelated services share: the edge of Cloudflare and the large public name servers.
//! Holding one stops far more than the service the owner means, so a hold on it is refused (ADR 0053 S9).
//! Pure logic, host-tested. Ported from the never-block list of the previous system's block ledger.
//!
//! The Cloudflare ranges are the published ones (https://www.cloudflare.com/ips-v4). They change rarely; a range
//! missing here means only that a hold on it is allowed, as before.

/// (network, prefix length)
const SHARED: [(u32, u8); 23] = [
    // Cloudflare's edge
    (net(173, 245, 48, 0), 20), (net(103, 21, 244, 0), 22), (net(103, 22, 200, 0), 22), (net(103, 31, 4, 0), 22),
    (net(141, 101, 64, 0), 18), (net(108, 162, 192, 0), 18), (net(190, 93, 240, 0), 20), (net(188, 114, 96, 0), 20),
    (net(197, 234, 240, 0), 22), (net(198, 41, 128, 0), 17), (net(162, 158, 0, 0), 15), (net(104, 16, 0, 0), 13),
    (net(104, 24, 0, 0), 14), (net(172, 64, 0, 0), 13), (net(131, 0, 72, 0), 22),
    // public name servers: Cloudflare, Google, Quad9, OpenDNS
    (net(1, 1, 1, 0), 24), (net(1, 0, 0, 0), 24), (net(8, 8, 8, 0), 24), (net(8, 8, 4, 0), 24),
    (net(9, 9, 9, 0), 24), (net(149, 112, 112, 0), 24), (net(208, 67, 222, 0), 24), (net(208, 67, 220, 0), 24),
];

const fn net(a: u8, b: u8, c: u8, d: u8) -> u32 {
    u32::from_be_bytes([a, b, c, d])
}

/// Does this address belong to very many services at once?
pub fn shared(ip: u32) -> bool {
    SHARED.iter().any(|&(n, len)| (ip ^ n) >> (32 - len) == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_is_a_real_network_and_covers_exactly_itself() {
        for &(n, len) in &SHARED {
            let last = n | (u32::MAX >> len);
            assert_eq!(n & (u32::MAX >> len), 0, "{n:#x}/{len} has host bits");
            assert!(shared(n) && shared(last), "{n:#x}/{len}");
        }
    }

    #[test]
    fn the_neighbours_of_the_ranges_can_be_held() {
        // 104.16.0.0/13 and 104.24.0.0/14 are one block, 104.16.0.0 to 104.27.255.255; 172.64.0.0/13 ends at 172.71
        for ip in [net(104, 15, 255, 255), net(104, 28, 0, 0), net(172, 63, 255, 255), net(172, 72, 0, 0),
                   net(1, 1, 0, 255), net(1, 1, 2, 0), net(8, 8, 9, 0), net(9, 9, 8, 255), net(162, 157, 255, 255), net(162, 160, 0, 0)] {
            assert!(!shared(ip), "{ip:#x}");
        }
        assert!(shared(net(104, 27, 255, 255)) && shared(net(172, 71, 255, 255)) && shared(net(162, 159, 200, 1)));
    }

    #[test]
    fn home_and_ordinary_internet_addresses_are_not_shared() {
        for ip in [0, net(10, 0, 0, 5), net(192, 168, 1, 1), net(172, 16, 0, 1), net(203, 0, 113, 9), net(198, 51, 100, 66), u32::MAX] {
            assert!(!shared(ip), "{ip:#x}");
        }
    }
}
