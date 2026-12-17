// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D3 + A1 (Accepted, #2612), K-NIR KN-1 + KN-3 (docs/research/knir-kernel-network-graph-2026-12-17.md §3; HomePods'
//! answer and the D3 amendment: docs/research/knir-homepods-response-2026-12-17.md §5): what a supervised service
//! needs, and "probe what it needs first". Pure, no state; bench feature `svcdeps` (the host tests always build
//! it). The shipping supervisor table, journal record and warm-reset snapshot are untouched until the soak.
//!
//! **Dependencies are between probes, not between components.** At component level the pilot has a cycle: the LAN DNS
//! answer needs the WAN (upstream), and the WAN's DHCP / RA / PPPoE parsing runs in `el0-lansvc`
//! (`kernel/src/lansvc.rs` `install_dhcp`). A node here is ONE functional check. It names the supervised component whose
//! rungs act when it fails with its needs healthy, or none (a probe-only node: the WAN link, the upstream resolver and
//! detection are not supervised components, so the supervisor cannot restart them). The chain is then acyclic:
//! lansvc's call path -> WAN link -> the resolver answers -> lansvc parses the answer.
//!
//! heqk does not resolve names: a LAN query to the AP is forwarded to the upstream resolver (`arch-aarch64/src/nat.rs`)
//! and `el0-lansvc` parses it for Shield. So "DNS works" is two checks: the resolver answers the device's own query
//! (`dns.resolver`, probe-only: restarting lansvc cannot fix a resolver), and that answer walks through `el0-lansvc` to
//! the same facts as the in-kernel parser (`dns.upstream`, owned by `el0-lansvc`).
//!
//! The resolver gives the supervisor one of three answers: the node is healthy; the node failed but something it needs
//! failed first (`Blocked`, with the deepest failing need as the cause, and NO rung is spent on the node); or the node
//! failed with every need healthy (`Act`: the owner's ladder runs, or, for a probe-only node, the failure is reported).
//! Each probe runs at most once per resolve.

use crate::superv::{C_LANSVC, C_TLSHOST, C_WIFI_SRV};

/// The supervisor component id of `wifi` (the Wi-Fi link as a whole, its ladder in `wifiheal`). Pinned by a test.
pub const C_WIFI_LINK: u8 = 5;

/// One functional check.
#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub name: &'static str,
    /// The supervised component whose rungs act on this node's failure; None = probe-only (reported, never restarted).
    pub owner: Option<u8>,
    /// The nodes (indices into `NODES`) this check cannot pass without.
    pub needs: &'static [u8],
}

pub const N_LANSVC_CALL: u8 = 0;
pub const N_WAN_LINK: u8 = 1;
pub const N_DNS_RESOLVER: u8 = 2;
pub const N_DNS_UPSTREAM: u8 = 3;
pub const N_TLSHOST_CALL: u8 = 4;
pub const N_TLS_HELLO: u8 = 5;
pub const N_WIFI_SRV_CALL: u8 = 6;
pub const N_WIFI_LINK: u8 = 7;
pub const N_DETECT: u8 = 8;

/// The K-NIR pilot (five services: WAN, DNS/DHCP, Wi-Fi, the TLS host, detection). Accepted with ADR 0089 A1 (#2612), bench-only until the soak; the
/// edges are A1.1's table, and each says why it exists.
pub const NODES: [Node; 9] = [
    // H4a today: an echo of a fixed pattern through the server's full call path (kernel/src/lansvc.rs:303).
    Node { name: "lansvc.call", owner: Some(C_LANSVC), needs: &[] },
    // The uplink holds an address: its DHCP / RA / PPPoE control is parsed in el0-lansvc (lansvc.rs install_dhcp).
    Node { name: "wan.link", owner: None, needs: &[N_LANSVC_CALL] },
    // KN-2: the upstream resolver answers the device's own query (root NS, kernel/src/wandns.rs). Probe-only.
    Node { name: "dns.resolver", owner: None, needs: &[N_WAN_LINK] },
    // KN-2: the resolver's answer walks through el0-lansvc to the same facts as the in-kernel parser (the Shield path).
    Node { name: "dns.upstream", owner: Some(C_LANSVC), needs: &[N_LANSVC_CALL, N_DNS_RESOLVER] },
    // H4a today (kernel/src/tlshost.rs:408).
    Node { name: "tlshost.call", owner: Some(C_TLSHOST), needs: &[] },
    // KN-2: a local ClientHello gets a ServerHello (Mission Control's TLS; it needs no uplink).
    Node { name: "tls.hello", owner: Some(C_TLSHOST), needs: &[N_TLSHOST_CALL] },
    // The Wi-Fi server's call path (el0-wifi IS the Wi-Fi data path, hal::superv Entry docs).
    Node { name: "wifi.srv", owner: Some(C_WIFI_SRV), needs: &[] },
    // The link health classifier (TX freeze, firmware halt, bus faults) that drives the wifiheal ladder.
    Node { name: "wifi.link", owner: Some(C_WIFI_LINK), needs: &[N_WIFI_SRV_CALL] },
    // KN-2: a frame injected at the tap reaches the detector (in-kernel decide(); probe-only).
    Node { name: "detect.tap", owner: None, needs: &[] },
];

/// At most 32 nodes (the resolver keeps u32 masks).
pub const MAX_NODES: usize = 32;

/// True when every `needs` index is in range and the graph has no cycle. Kahn's algorithm, usable in a const.
pub const fn acyclic(nodes: &[Node]) -> bool {
    let n = nodes.len();
    if n > MAX_NODES {
        return false;
    }
    let mut done: u32 = 0;
    let mut progress = true;
    while progress {
        progress = false;
        let mut i = 0;
        while i < n {
            if done & (1 << i) == 0 {
                let needs = nodes[i].needs;
                let mut ready = true;
                let mut k = 0;
                while k < needs.len() {
                    let d = needs[k] as usize;
                    if d >= n || d == i || done & (1 << d) == 0 {
                        ready = false;
                    }
                    k += 1;
                }
                if ready {
                    done |= 1 << i;
                    progress = true;
                }
            }
            i += 1;
        }
    }
    done.count_ones() as usize == n
}

// KN-1: the table is checked when the kernel is built.
const _: () = assert!(acyclic(&NODES));

/// What the supervisor does about a node.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Healthy,
    /// The node failed, and so did something it needs: no rung is spent on it. `cause` is the deepest failing need
    /// (the node to act on, or to report, first).
    Blocked { cause: u8 },
    /// The node failed with every need healthy: run its owner's ladder (or report it, if probe-only).
    Act,
}

/// One resolve: each probe runs at most once (`probe(node) == true` means the check passed).
pub struct Resolver<'a, P: FnMut(u8) -> bool> {
    nodes: &'a [Node],
    probe: P,
    probed: u32,
    passed: u32,
    /// How many probes this resolve ran (the cost against the loop budget).
    pub probes: u32,
}

impl<'a, P: FnMut(u8) -> bool> Resolver<'a, P> {
    pub fn new(nodes: &'a [Node], probe: P) -> Self {
        Resolver { nodes, probe, probed: 0, passed: 0, probes: 0 }
    }

    fn ok(&mut self, i: u8) -> bool {
        let bit = 1u32 << i;
        if self.probed & bit == 0 {
            self.probed |= bit;
            self.probes += 1;
            if (self.probe)(i) {
                self.passed |= bit;
            }
        }
        self.passed & bit != 0
    }

    /// Resolve node `i`. Needs are checked in table order; the first failing need decides the cause. Recursion depth
    /// is bounded by the (acyclic) table's length.
    pub fn resolve(&mut self, i: u8) -> Verdict {
        if i as usize >= self.nodes.len() || self.ok(i) {
            return Verdict::Healthy;
        }
        let needs = self.nodes[i as usize].needs;
        for &d in needs {
            if !self.ok(d) {
                return match self.resolve(d) {
                    Verdict::Blocked { cause } => Verdict::Blocked { cause },
                    _ => Verdict::Blocked { cause: d },
                };
            }
        }
        Verdict::Act
    }
}

/// The component whose ladder runs for an `Act` on node `i` (None = probe-only: report, never restart).
pub fn owner(i: u8) -> Option<u8> {
    NODES.get(i as usize).and_then(|n| n.owner)
}

pub fn node_name(i: u8) -> &'static str {
    NODES.get(i as usize).map_or("unknown", |n| n.name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::superv::COMPONENTS;

    fn run(fail: &[u8], node: u8) -> (Verdict, u32) {
        let mut r = Resolver::new(&NODES, |i| !fail.contains(&i));
        let v = r.resolve(node);
        (v, r.probes)
    }

    #[test]
    fn ids_pinned() {
        assert_eq!(COMPONENTS[C_WIFI_LINK as usize], "wifi");
        for (i, n) in NODES.iter().enumerate() {
            for &d in n.needs {
                assert!((d as usize) < i, "{} needs a later node: keep the table in dependency order", n.name);
            }
        }
        let names = ["lansvc.call", "wan.link", "dns.resolver", "dns.upstream", "tlshost.call", "tls.hello", "wifi.srv", "wifi.link", "detect.tap"];
        for (i, s) in names.iter().enumerate() {
            assert_eq!(node_name(i as u8), *s);
        }
    }

    #[test]
    fn the_component_level_cycle_is_refused() {
        // lansvc needs the WAN (DNS upstream) and the WAN needs lansvc (its control parsing): one node each = a cycle.
        const CYC: [Node; 2] = [
            Node { name: "lansvc", owner: Some(C_LANSVC), needs: &[1] },
            Node { name: "wan", owner: None, needs: &[0] },
        ];
        assert!(!acyclic(&CYC));
        assert!(acyclic(&NODES));
        assert!(!acyclic(&[Node { name: "self", owner: None, needs: &[0] }]));
        assert!(!acyclic(&[Node { name: "oob", owner: None, needs: &[3] }]));
    }

    #[test]
    fn healthy_runs_one_probe() {
        assert_eq!(run(&[], N_DNS_UPSTREAM), (Verdict::Healthy, 1));
    }

    #[test]
    fn upstream_down_blocks_dns_and_spends_no_rung() {
        // The K-NIR case: DNS answers nothing because the WAN is down, lansvc itself is fine.
        let (v, probes) = run(&[N_DNS_UPSTREAM, N_DNS_RESOLVER, N_WAN_LINK], N_DNS_UPSTREAM);
        assert_eq!(v, Verdict::Blocked { cause: N_WAN_LINK });
        assert_eq!(owner(N_WAN_LINK), None); // reported, never restarted
        assert_eq!(probes, 4);
        // the WAN is up but the resolver does not answer: blocked on the resolver, still no rung on lansvc
        assert_eq!(run(&[N_DNS_UPSTREAM, N_DNS_RESOLVER], N_DNS_UPSTREAM).0, Verdict::Blocked { cause: N_DNS_RESOLVER });
        assert_eq!(owner(N_DNS_RESOLVER), None);
    }

    #[test]
    fn lansvc_down_is_the_root_of_both() {
        let fail = [N_LANSVC_CALL, N_WAN_LINK, N_DNS_RESOLVER, N_DNS_UPSTREAM];
        assert_eq!(run(&fail, N_DNS_UPSTREAM).0, Verdict::Blocked { cause: N_LANSVC_CALL });
        assert_eq!(run(&fail, N_WAN_LINK).0, Verdict::Blocked { cause: N_LANSVC_CALL });
        assert_eq!(run(&fail, N_LANSVC_CALL).0, Verdict::Act);
        assert_eq!(owner(N_LANSVC_CALL), Some(C_LANSVC));
    }

    #[test]
    fn a_failure_with_healthy_needs_acts_on_its_owner() {
        assert_eq!(run(&[N_DNS_UPSTREAM], N_DNS_UPSTREAM).0, Verdict::Act);
        assert_eq!(run(&[N_TLS_HELLO], N_TLS_HELLO).0, Verdict::Act);
        assert_eq!(owner(N_TLS_HELLO), Some(C_TLSHOST));
        assert_eq!(run(&[N_WIFI_LINK, N_WIFI_SRV_CALL], N_WIFI_LINK).0, Verdict::Blocked { cause: N_WIFI_SRV_CALL });
        assert_eq!(run(&[N_DETECT], N_DETECT).0, Verdict::Act);
        assert_eq!(owner(N_DETECT), None);
    }

    #[test]
    fn independent_chains_do_not_block_each_other() {
        // A WAN outage never blocks Mission Control's TLS or the Wi-Fi link.
        let fail = [N_WAN_LINK, N_DNS_RESOLVER, N_DNS_UPSTREAM];
        assert_eq!(run(&fail, N_TLS_HELLO).0, Verdict::Healthy);
        assert_eq!(run(&fail, N_WIFI_LINK).0, Verdict::Healthy);
    }

    #[test]
    fn each_probe_runs_once_per_resolve() {
        let mut calls = [0u8; 9];
        let mut r = Resolver::new(&NODES, |i| {
            calls[i as usize] += 1;
            false
        });
        assert_eq!(r.resolve(N_DNS_UPSTREAM), Verdict::Blocked { cause: N_LANSVC_CALL });
        assert_eq!(r.resolve(N_WAN_LINK), Verdict::Blocked { cause: N_LANSVC_CALL });
        assert_eq!(r.probes, 3); // the first failing need decides: dns.resolver is never asked
        drop(r);
        assert!(calls.iter().all(|&c| c <= 1));
    }

    #[test]
    fn out_of_range_is_healthy_not_a_panic() {
        assert_eq!(run(&[], 200).0, Verdict::Healthy);
        assert_eq!(owner(200), None);
        assert_eq!(node_name(200), "unknown");
    }
}
