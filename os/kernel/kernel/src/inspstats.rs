// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! MVP gap plan phase 6 (2026-12-09): the inspection counters Mission Control shows. The access point loop
//! keeps them in its own structures (`FwdCounters`, the DHCP server, NAT, the uplink, the IPv6 router) and
//! printed them only on the serial beat. Once per beat it now copies them here, and `/api/health` reports them as
//! its `inspection` object. One writer (the loop), any reader; a value is at most one beat old.

use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The JSON names, in slot order. Append only: a reader may rely on the order.
pub const NAMES: [&str; N] = [
    "ids_drop_out",     // IDS drops, LAN to WAN
    "ids_drop_in",      // IDS drops, WAN to LAN
    "bind_drop",        // a station's frame from an address it does not hold the lease of
    "eth1_ids_drop",    // wired LAN port: ARP / VLAN frames the L2 gate dropped (audit A3)
    "chaddr_spoof",     // DHCP requests refused: chaddr is not the sender's MAC (audit A1)
    "gw_claims",        // unsolicited ARP claims of the WAN gateway's address, not learned (audit A2)
    "gw_refresh",       // the WAN gateway's MAC re-learned from a solicited reply
    "frag_drop",        // inbound IPv4 fragments dropped by NAT (F4: TCP, out of order, overlap, no first fragment)
    "too_big",          // inbound frames larger than the LAN MTU
    "icmp_ttl",         // F1: ICMP Time Exceeded sent (TTL 1 through the AP)
    "icmp_frag_needed", // F1: ICMP Fragmentation Needed sent (DF larger than the WAN MTU)
    "frag_out",         // F1: outbound datagrams fragmented to the WAN MTU
    "icmp_limited",     // F1: ICMP errors withheld by the 20/s budget
    "too_big_drop",     // F1: oversized frames dropped (no ICMP possible)
    "v6_icmp_err",      // F1: ICMPv6 Time Exceeded / Packet Too Big sent
    "v6_icmp_limited",  // F1: ICMPv6 errors withheld by the budget
    "eth1_nolink",      // wired LAN port: frames refused, no link
    "eth1_busy",        // wired LAN port: frames refused, ring full
    "frag_fwd",         // F4: IPv4 fragments forwarded through the NAT (UDP / ICMP echo, in order)
    "out_frag_drop",    // F4: outbound IPv4 fragments refused (TCP, out of order, overlap, no first fragment)
];
pub const N: usize = 20;

static S: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];

/// The loop's beat: replace every slot.
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn publish(v: &[u64; N]) {
    for (s, &x) in S.iter().zip(v) {
        s.store(x, Relaxed);
    }
}

/// The `inspection` object (with the WAN event budget's suppressed count, which the rule plane keeps itself).
#[cfg_attr(not(feature = "mcserve"), allow(dead_code))]
pub fn write_json(w: &mut dyn Write) {
    let _ = w.write_str("{");
    for (i, (name, s)) in NAMES.iter().zip(S.iter()).enumerate() {
        let _ = write!(w, "{}\"{}\":{}", if i > 0 { "," } else { "" }, name, s.load(Relaxed));
    }
    let _ = write!(w, ",\"wan_events_suppressed\":{},\"dns_inside_answers\":{},\"dns_zero_answers\":{}}}", crate::rules::WAN_EVENT_SUPPRESSED.load(Relaxed),
        crate::dnswatch::private_seen(), crate::dnswatch::zero_seen()); // rule 151: every such answer; those that were 0.0.0.0 or `::`
}
