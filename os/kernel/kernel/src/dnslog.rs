// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The per-device DNS log the job issuer reads: each client query Shield sees (client, qname) and whether the
//! upstream answer was NXDOMAIN. The `dns` input of Neuro's card contract (`neuro_contract::cards::Dns`: DNS groups,
//! NXDOMAIN share, label entropy, novelty).
//!
//! Fed by two hooks in `shield.rs` (observe-only: Shield's decisions and answers are unchanged): every recorded query,
//! and every upstream reply with rcode NXDOMAIN (Shield's own blocked-name answers are NXDOMAIN too, recorded as
//! such by the query hook when the verdict is a block).
//!
//! Bounded and allocation-free: a ring of `RING` records in .bss (78 B each, about 20 KiB). Owner data: qnames say
//! what a household looks up, so it is RAM only, never persisted, and a reboot (or a factory reset, which reboots)
//! clears it.

// The readers serve the job issuer (smpboot builds today); the feed (Shield's hooks) is always live.
#![cfg_attr(not(feature = "smpboot"), allow(dead_code))]

/// Records kept (newest overwrite the oldest).
pub const RING: usize = 256;
/// Longest qname kept (longer ones are kept truncated; the card contract caps qnames at 253 anyway).
pub const NAME_MAX: usize = 64;

#[derive(Clone, Copy)]
struct Rec {
    /// Caller's time (cntpct ticks on a device); 0 = empty.
    t: u64,
    client: u32,
    nx: bool,
    nl: u8,
    name: [u8; NAME_MAX],
}

const EMPTY: Rec = Rec { t: 0, client: 0, nx: false, nl: 0, name: [0; NAME_MAX] };
static mut R: [Rec; RING] = [EMPTY; RING];
static mut HEAD: usize = 0;

fn ring() -> &'static mut [Rec; RING] {
    unsafe { &mut *core::ptr::addr_of_mut!(R) }
}

/// A query by `client` for `name` at `t` (`nx`: Shield itself answered NXDOMAIN, i.e. it blocked the name).
pub fn note_query(client: u32, name: &[u8], t: u64, nx: bool) {
    let nl = name.len().min(NAME_MAX);
    let mut r = Rec { t: t.max(1), client, nx, nl: nl as u8, name: [0; NAME_MAX] };
    r.name[..nl].copy_from_slice(&name[..nl]);
    let h = unsafe { &mut *core::ptr::addr_of_mut!(HEAD) };
    ring()[*h] = r;
    *h = (*h + 1) % RING;
}

/// An upstream NXDOMAIN answer to `client` for `name`: marks the newest matching query, or records one.
pub fn note_nx(client: u32, name: &[u8], t: u64) {
    let nl = name.len().min(NAME_MAX);
    let h = unsafe { *core::ptr::addr_of!(HEAD) };
    let r = ring();
    for k in 1..=RING {
        let i = (h + RING - k) % RING;
        let e = &mut r[i];
        if e.t != 0 && e.client == client && e.name[..e.nl as usize] == name[..nl] {
            e.nx = true;
            return;
        }
    }
    note_query(client, name, t, true);
}

/// `client`'s queries at or after `since`, newest first: `f(qname, nxdomain)`.
pub fn for_client(client: u32, since: u64, f: &mut dyn FnMut(&[u8], bool)) {
    let h = unsafe { *core::ptr::addr_of!(HEAD) };
    let r = ring();
    for k in 1..=RING {
        let e = &r[(h + RING - k) % RING];
        if e.t != 0 && e.t >= since && e.client == client {
            f(&e.name[..e.nl as usize], e.nx);
        }
    }
}

/// Forget everything (factory-reset path and tests).
pub fn reset() {
    *ring() = [EMPTY; RING];
    unsafe { *core::ptr::addr_of_mut!(HEAD) = 0 };
}

/// Pure checks for `[P-jobissue]`: per-client, newest first, an upstream NXDOMAIN marks the query, the time filter
/// holds, the ring is bounded (a flood overwrites, never grows).
pub fn selftest() -> bool {
    reset();
    let (a, b) = (0xC0A8_32DCu32, 0xC0A8_3207u32);
    note_query(a, b"example.com", 10, false);
    note_query(b, b"other.net", 11, false);
    note_query(a, b"x7qk2.example", 12, false);
    note_nx(a, b"x7qk2.example", 13);
    let mut seen = [(false, false); 3];
    let mut n = 0;
    for_client(a, 0, &mut |q, nx| {
        if n < 3 {
            seen[n] = (q == b"x7qk2.example" || q == b"example.com", nx);
        }
        n += 1;
    });
    let mut late = 0;
    for_client(a, 12, &mut |_, _| late += 1);
    for i in 0..(RING as u64 * 2) {
        note_query(b, b"flood.example", 100 + i, false);
    }
    let mut left = 0;
    for_client(a, 0, &mut |_, _| left += 1);
    let pass = n == 2 && seen[0] == (true, true) && seen[1] == (true, false) && late == 1 && left == 0;
    reset();
    pass
}
