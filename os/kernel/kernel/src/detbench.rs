// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Detection-accuracy benchmark (readiness checklist 4.1): replay a LABELLED frame corpus through the real
//! detection pipeline (`packet::verdict` → the signed rule plane, rate / scan / behavioural tiers, JA4, IOC)
//! with the detectors' clock pinned to each frame's recorded time, and count every alert per rule and per
//! label. Benign-labelled alerts are false positives; per-attack-label alerts give the detection coverage.
//!
//! QEMU only (`--features detbench`): the corpus is a raw virtio disk built on the host by
//! `tools/detbench/pcap2hqdb.py` from pcaps + label rules. Format `HQDB1`:
//!   LBA 0: "HQDB1\0\0\0" | nrec u64 | nlabels u8 | … | label names at byte 64 (16 bytes each, ≤ 24)
//!   LBA 1…: a byte stream of records  ts_us u64 | label u8 | 0 | len u16 | frame[len]
//! Output: `[DETBENCH] …` lines on the console, parsed by `tools/detbench/run.sh` into a report.

use arch_aarch64::virtio_blk::VirtioBlk;
use hal::BlockDev;

const MAX_LABELS: usize = 24; // label names at byte 64, 16 bytes each: 64 + 24 * 16 = 448 <= 512
const MAX_RULES: usize = 64;

struct Reader<'a> {
    dev: &'a VirtioBlk,
    lba: u64,
    sec: [u8; 512],
    off: usize,
    end: u64,
}
impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        if self.off == 512 {
            if self.lba >= self.end {
                return None;
            }
            self.dev.read_block(self.lba, &mut self.sec).ok()?;
            self.lba += 1;
            self.off = 0;
        }
        let b = self.sec[self.off];
        self.off += 1;
        Some(b)
    }
    fn fill(&mut self, out: &mut [u8]) -> Option<()> {
        for b in out.iter_mut() {
            *b = self.byte()?;
        }
        Some(())
    }
}

/// Run the benchmark if a corpus disk is attached. Returns false when there is none.
pub fn run() -> bool {
    let Some(dev) = VirtioBlk::open() else { return false };
    let mut h = [0u8; 512];
    if dev.read_block(0, &mut h).is_err() || &h[..8] != b"HQDB1\0\0\0" {
        return false;
    }
    let nrec = u64::from_le_bytes(h[8..16].try_into().unwrap());
    let nlab = (h[16] as usize).min(MAX_LABELS);
    let label = |i: usize| -> &str {
        let n = &h[64 + i * 16..64 + i * 16 + 16];
        core::str::from_utf8(&n[..n.iter().position(|&c| c == 0).unwrap_or(16)]).unwrap_or("?")
    };
    let mut frames = [0u64; MAX_LABELS];
    let mut drops = [0u64; MAX_LABELS];
    // (rule id, alerts per label)
    let mut rules: [(u16, [u64; MAX_LABELS]); MAX_RULES] = [(0, [0; MAX_LABELS]); MAX_RULES];
    let mut nrules = 0usize;
    // R-M2: DROPPED frames per (rule, verdict class) and label; rule 0 / class 0 = unattributed (no detector fired a
    // DROP for that frame: malformed / segmentation / VM-fault paths)
    let mut dropcls: [(u16, u8, [u64; MAX_LABELS]); MAX_RULES] = [(0, 0, [0; MAX_LABELS]); MAX_RULES];
    let mut ndrop = 0usize;
    let freq = crate::clock::freq().max(1);
    let mut rd = Reader { dev: &dev, lba: 1, sec: [0; 512], off: 512, end: dev.block_count() };
    let mut f = [0u8; 2048];
    let mut evs = [crate::events::Event { ts: 0, src: 0, rule_id: 0, severity: 0, verdict: 0, class: 0, dport: 0, dst: 0 }; 32];
    let mut done = 0u64;
    let mut t0 = 0u64;
    crate::rules::refire_reset();
    crate::behavioral::brute_reset();
    crate::behavioral::beacon_reset_for_test();
    crate::rules::arp_binding_reset();
    crate::rules::ra_router_reset();
    crate::ratelimit::VICTIM_SYN.reset();
    crate::ratelimit::REFLECT.reset();
    crate::ratelimit::udp_flood_reset();
    crate::ratelimit::sweep_reset();
    for _ in 0..nrec {
        let mut hd = [0u8; 12];
        if rd.fill(&mut hd).is_none() {
            break;
        }
        let ts_us = u64::from_le_bytes(hd[0..8].try_into().unwrap());
        let lab = (hd[8] as usize).min(MAX_LABELS - 1);
        let len = u16::from_le_bytes([hd[10], hd[11]]) as usize;
        if len > f.len() || rd.fill(&mut f[..len]).is_none() {
            break;
        }
        if t0 == 0 {
            t0 = ts_us;
        }
        // replay clock: the corpus starts 1 s after boot-time zero, real spacing preserved
        let rel = ts_us.saturating_sub(t0) + 1_000_000;
        crate::clock::replay_set((rel as u128 * freq as u128 / 1_000_000) as u64);
        frames[lab] += 1;
        crate::rules::LAST_DROP.store(0, core::sync::atomic::Ordering::Relaxed);
        // the corpus carries no ingress port: a frame from a LAN (RFC 1918 / CGNAT) source was captured on the LAN
        // side, so it replays as LAN ingress (rules 1/2/3 observe it); everything else replays as WAN
        let s4 = crate::net::eth_ipv4_src(&f[..len]);
        let lan_in = s4 != 0 && crate::net::is_lan_v4(s4);
        let v = if lan_in { crate::packet::verdict_lan(&f[..len]) } else { crate::packet::verdict_wan(&f[..len]) };
        if v.1 == crate::packet::DROP {
            drops[lab] += 1;
            let ld = crate::rules::LAST_DROP.load(core::sync::atomic::Ordering::Relaxed);
            let key = ((ld >> 8) as u16, (ld & 0xff) as u8);
            let i = match dropcls[..ndrop].iter().position(|d| (d.0, d.1) == key) {
                Some(i) => Some(i),
                None if ndrop < MAX_RULES => {
                    dropcls[ndrop].0 = key.0;
                    dropcls[ndrop].1 = key.1;
                    ndrop += 1;
                    Some(ndrop - 1)
                }
                None => None,
            };
            if let Some(i) = i {
                dropcls[i].2[lab] += 1;
            }
        }
        // the AP's forwarding path: outbound bytes per inside source (exfil, parity G3), LAN -> internet only
        if len >= 34 && f[12] == 0x08 && f[13] == 0x00 && f[26..29] == [10, 99, 0] && f[30..33] != [10, 99, 0] {
            let src = u32::from_be_bytes([f[26], f[27], f[28], f[29]]);
            let dst = u32::from_be_bytes([f[30], f[31], f[32], f[33]]);
            let _ = crate::rules::exfil_verdict(src, dst, u16::from_be_bytes([f[16], f[17]]) as u64);
        }
        // the AP's DNS path too (Shield decisions, DGA scoring, IOC domains) — it reports through the same events
        let mut dr = [0u8; 600];
        let _ = crate::shield::on_client_frame(&f[..len], &[0x02, 0, 0, 0, 0, 0x01], &mut dr, crate::clock::ticks());
        let n = crate::events::drain(&mut evs);
        for e in &evs[..n] {
            let i = match rules[..nrules].iter().position(|r| r.0 == e.rule_id) {
                Some(i) => i,
                None if nrules < MAX_RULES => {
                    rules[nrules].0 = e.rule_id;
                    nrules += 1;
                    nrules - 1
                }
                None => continue,
            };
            rules[i].1[lab] += 1;
            // DET-01 review: the first 3 hits per rule and label, with the flow that fired (local corpus only)
            if rules[i].1[lab] <= 3 {
                // The frame's own kind decides what identifies it: IPv4 -> the event's tuple; ARP (rule 127 / 102,
                // no IPv4 header) -> sender IP + MAC and target IP; IPv6 (rule 121 rogue RA ...) -> the source MAC.
                // MB 2026-11-13: ARP hits were printed as "IPv6 frame", which hid the proxy-ARP router behind 127.
                let et = if len >= 14 { [f[12], f[13]] } else { [0, 0] };
                let sm = if len >= 12 { [f[6], f[7], f[8], f[9], f[10], f[11]] } else { [0u8; 6] };
                let (a, b) = (e.src.to_be_bytes(), e.dst.to_be_bytes());
                let head = format_args!(" [DETBENCH] hit rule={} label={} t={}s ", e.rule_id, label(lab), rel / 1_000_000);
                match et {
                    [0x08, 0x06] if len >= 42 => arch_aarch64::_print(format_args!(
                        "{}ARP op={} sender={}.{}.{}.{} is-at {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} target={}.{}.{}.{} (eth src {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})\n",
                        head, u16::from_be_bytes([f[20], f[21]]), f[28], f[29], f[30], f[31], f[22], f[23], f[24], f[25], f[26], f[27],
                        f[38], f[39], f[40], f[41], sm[0], sm[1], sm[2], sm[3], sm[4], sm[5])),
                    [0x08, 0x00] => arch_aarch64::_print(format_args!(
                        "{}src={}.{}.{}.{} dst={}.{}.{}.{} dport={}\n", head, a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3], e.dport)),
                    _ => arch_aarch64::_print(format_args!(
                        "{}ethertype={:02x}{:02x} (no IPv4 tuple) eth src {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
                        head, et[0], et[1], sm[0], sm[1], sm[2], sm[3], sm[4], sm[5])),
                }
            }
        }
        done += 1;
    }
    crate::clock::replay_set(0);
    arch_aarch64::_print(format_args!(" [DETBENCH] corpus: {} of {} records replayed, {} labels\n", done, nrec, nlab));
    for l in 0..nlab {
        arch_aarch64::_print(format_args!(" [DETBENCH] label={} frames={} drops={}\n", label(l), frames[l], drops[l]));
    }
    rules[..nrules].sort_unstable_by_key(|r| r.0);
    for r in &rules[..nrules] {
        let info = crate::rulecat::lookup_or_generic(r.0);
        arch_aarch64::_print(format_args!(" [DETBENCH] rule={} msg=\"{}\"", r.0, info.msg));
        for l in 0..nlab {
            arch_aarch64::_print(format_args!(" {}={}", label(l), r.1[l]));
        }
        arch_aarch64::_print(format_args!("\n"));
    }
    // R-M2: what dropped the frames. class: 3/4 rate-limit (under / over), 5 frame drop (signature / L2), 6 confirmed
    // (quarantine); rule=0 class=0 = no detector fired a DROP for the frame (malformed / segmentation / VM fault)
    dropcls[..ndrop].sort_unstable_by_key(|d| (d.0, d.1));
    for d in &dropcls[..ndrop] {
        arch_aarch64::_print(format_args!(" [DETBENCH] drop rule={} class={}", d.0, d.1));
        for l in 0..nlab {
            arch_aarch64::_print(format_args!(" {}={}", label(l), d.2[l]));
        }
        arch_aarch64::_print(format_args!("\n"));
    }
    arch_aarch64::_print(format_args!(" [DETBENCH] DONE\n"));
    true
}
