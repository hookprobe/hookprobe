// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! M-NAT1 — a bounded, no-alloc IPv4 source-NAT (masquerade) between the WiFi-AP /
//! eth1-LAN side (10.99.0.0/24, heqk = 10.99.0.1) and the end0 WAN lease.
//!
//! Shape (uplink/NAT deep review 2026-09-11, B3/B4/B5): a fixed table of `N` entries
//! keyed on (proto, inside ip, inside port-or-icmp-id); the OUTSIDE port/id comes from a keyed
//! PRF (its key from the hardware TRNG) and is resolved back through `OWNER` (O(1), no hash). Every
//! rewrite recomputes the IPv4 + L4 checksums in full (segments are small — the SDIO
//! data path caps a WiFi-bound frame at ~496 B, so the TCP MSS is clamped on every SYN
//! / SYN-ACK crossing the WiFi leg). TTL is decremented (drop at ≤1). GEM RX frames
//! carry the 4-byte FCS (NCFGR bit 17 not set): the inbound path trims to the IPv4
//! total length before forwarding. Entries expire by `last` (cntpct); a full table gives up
//! the longest idle entry in reach, and a client that holds more than half of it pays with its own.

use hal::{csum_adjust, inet_csum, pseudo_sum};

/// Concurrent IPv4 mappings (audit 2026-11-10 A7: a household's phones, TVs and IoT easily hold more than
/// the old 256 flows; the forward lookup is hashed, so the size no longer costs per-packet time).
const N: usize = 4096;
/// The table's size (the connection table the saturation event is keyed on).
pub const TABLE_SLOTS: usize = N;
/// Remote addresses one mapping remembers (address-dependent filtering, RFC 4787 §5). Audit F6 (2026-12-10): 4 lost
/// inbound for P2P / ICE with more peers (a client probes several candidates from one socket). 8 keeps the
/// filtering (never endpoint-independent) and costs 16 bytes per entry: 96 B x 4096 = 384 KiB of .bss (was 320).
pub const REMOTES: usize = 8;
/// Forward index: open addressing over `HN` buckets (load <= 50 %), value = entry index + 1 (0 = empty).
const HN: usize = 2 * N;
/// First outside port / ICMP id; they run from here to 65535.
pub const EXT_BASE: u16 = 40000;
const PORTS: usize = 65536 - EXT_BASE as usize;
/// Lists of mappings per inside station. A station is its Ethernet address, however many IP addresses it sends from; the
/// list is a keyed hash of it (`station`), so two stations share one with a chance of 1 in `CLIENTS`.
const CLIENTS: usize = 1024;
/// Largest ethernet frame the WiFi data path can SEND to a station: one byte-mode CMD53
/// (512 B) minus the 16-B SDPCM/BDC header. RX now takes full-MTU frames (chunked remainder
/// reads, proven on metal); TX beyond this must wait for a proven block-mode CMD53 —
/// chunked writes desynchronised the firmware (metal 2026-10-09). Bigger inbound frames are
/// dropped and counted (`in_too_big`); the MSS clamp keeps TCP under it.
#[cfg(not(feature = "wifi-bigtx"))]
pub const WIFI_MAX_FRAME: usize = 496;
/// Bench build: block-mode CMD53 carries full-MTU frames to a station.
#[cfg(feature = "wifi-bigtx")]
pub const WIFI_MAX_FRAME: usize = 1514;
/// MSS advertised to both ends. Kept at the pre-M-NAT4 value for this image as the hedge:
/// TCP stays provably within one 512-B transfer either way, while big UDP (QUIC) is the
/// first traffic to exercise the chunked path. Raise to ~1400 once metal proves chunking.
#[cfg(not(feature = "wifi-bigtx"))]
pub const MSS_CLAMP: u16 = 430;
/// With block-mode TX (the Linux-traced sequence, metal-proven 2026-11-04: 1,773 full-MTU frames
/// to an iPhone, 0 failures) a station takes full 1514-B frames: the standard MSS for a 1500-B
/// MTU. The clamp still lowers larger advertisements; it never raises one.
#[cfg(feature = "wifi-bigtx")]
pub const MSS_CLAMP: u16 = 1460;

/// Inside link ids (`Entry.in_if`): replies go back out the link the flow came in on.
pub const IF_WIFI: u8 = 0;
pub const IF_ETH1: u8 = 1;

#[derive(Clone, Copy)]
struct Entry {
    used: bool,
    proto: u8,
    in_if: u8,
    in_mac: [u8; 6],
    in_ip: [u8; 4],
    in_port: u16, // TCP/UDP src port, or ICMP echo id
    last: u64,    // cntpct of the last packet either way
    /// DNS redirect: the address the client actually queried (the AP's own IP) when the query
    /// was forwarded to the upstream resolver — replies get it back as their source. 0 = none.
    dnat_from: [u8; 4],
    /// The remote addresses this mapping has SENT to (the last `REMOTES`, round-robin). Inbound is admitted only
    /// from one of them — address-dependent filtering (RFC 4787 §5). Peer review SEC-M2: with the mapping
    /// keyed on the external port alone, ANY internet host spraying the (sequential) ports 40000.. reached
    /// a client with a live session and bypassed `wan in`.
    remotes: [[u8; 4]; REMOTES],
    rnext: u8,
    /// Observe (job issuer evidence): TCP flags seen on this mapping (`TCP_*`). Fits the struct's padding.
    tcp: u8,
    /// DNS redirect: the upstream resolver the query was forwarded to (re-review P3).
    dnat_to: [u8; 4],
    /// Flow view (Observe): when the mapping was made, the first destination port it sent to, and
    /// the IP bytes carried each way.
    first: u64,
    dport: u16,
    bytes_out: u64,
    bytes_in: u64,
    /// The WAN address this mapping was translated to (sealed-config step 9: `flush_wan` after a live WAN change).
    wan: [u8; 4],
}
const EMPTY: Entry = Entry { used: false, proto: 0, in_if: 0, in_mac: [0; 6], in_ip: [0; 4], in_port: 0, last: 0, dnat_from: [0; 4], remotes: [[0; 4]; REMOTES], rnext: 0, tcp: 0, dnat_to: [0; 4], first: 0, dport: 0, bytes_out: 0, bytes_in: 0, wan: [0; 4] };
static mut TABLE: [Entry; N] = [EMPTY; N];
// The TCP flags byte lives in Entry's padding: the 4096-entry table does not grow (96 B per entry since audit F6).
const _: () = assert!(core::mem::size_of::<Entry>() == 96);

/// `FlowView::tcp` bits: what a mapping's TCP packets showed (observation only; forwarding never reads them).
pub const TCP_SYNACK_IN: u8 = 1;
pub const TCP_RST_IN: u8 = 2;
pub const TCP_RST_OUT: u8 = 4;
static mut HIDX: [u16; HN] = [0; HN];
/// ADR 0067 D1 work counters: the most table entries one new flow examined, and the bytes the last
/// rewrite checksummed.
static mut SCAN_MAX: u32 = 0;
/// New-flow slot allocation without a table scan (ADR 0067 E3). Slots `FRESH..N` were never used;
/// `FREE[..NFREE]` are slots `flush_wan` released; `HAND` is where the full-table sweep resumes.
/// Invariant: a slot is unused exactly when it is `>= FRESH` or on the `FREE` stack.
const SWEEP: usize = 32;
static mut FRESH: u16 = 0;
static mut FREE: [u16; N] = [0; N];
static mut NFREE: u16 = 0;
static mut HAND: u16 = 0;
/// The outside port of the mapping in slot `i` (0 = none), and the reverse: slot + 1 holding port `EXT_BASE + p`.
static mut XPORT: [u16; N] = [0; N];
static mut OWNER: [u16; PORTS] = [0; PORTS];
/// The list slot `i` is in (its station may change its Ethernet address meanwhile).
static mut SLOT_CL: [u16; N] = [0; N];
/// Each station's mappings, oldest first: how many, the ends of its list, and the links (slot + 1, 0 = none).
static mut CL_N: [u16; CLIENTS] = [0; CLIENTS];
/// The client that holds more than half of the table, + 1 (0 = none; there can be only one).
static mut HOG: u16 = 0;
static mut CL_HEAD: [u16; CLIENTS] = [0; CLIENTS];
static mut CL_TAIL: [u16; CLIENTS] = [0; CLIENTS];
static mut NEXT: [u16; N] = [0; N];
static mut PREV: [u16; N] = [0; N];

/// Forget every mapping (the boot self-tests, which own the table before any traffic).
fn reset_all() {
    unsafe {
        for e in (*core::ptr::addr_of_mut!(TABLE)).iter_mut() {
            *e = EMPTY;
        }
        (*core::ptr::addr_of_mut!(HIDX)).fill(0);
        FRESH = 0;
        NFREE = 0;
        HAND = 0;
        (*core::ptr::addr_of_mut!(XPORT)).fill(0);
        (*core::ptr::addr_of_mut!(OWNER)).fill(0);
        (*core::ptr::addr_of_mut!(CL_N)).fill(0);
        HOG = 0;
        (*core::ptr::addr_of_mut!(CL_HEAD)).fill(0);
        (*core::ptr::addr_of_mut!(CL_TAIL)).fill(0);
    }
}

/// The list of the station with Ethernet address `mac`.
fn station(mac: &[u8; 6]) -> usize {
    let k = unsafe { HKEY };
    (hal::siphash24(k[0], k[1], mac) % CLIENTS as u64) as usize
}

// SAFETY of the statics below: the NAT's single writer (the forwarding path on core 0), as TABLE.

/// Put slot `i` at the young end of client `c`'s list.
fn link(i: usize, c: usize) {
    unsafe {
        let (next, prev) = (&mut *core::ptr::addr_of_mut!(NEXT), &mut *core::ptr::addr_of_mut!(PREV));
        let (head, tail) = (&mut *core::ptr::addr_of_mut!(CL_HEAD), &mut *core::ptr::addr_of_mut!(CL_TAIL));
        SLOT_CL[i] = c as u16;
        next[i] = 0;
        prev[i] = tail[c];
        match tail[c] {
            0 => head[c] = i as u16 + 1,
            t => next[t as usize - 1] = i as u16 + 1,
        }
        tail[c] = i as u16 + 1;
        CL_N[c] += 1;
        if CL_N[c] as usize > N / 2 {
            HOG = c as u16 + 1;
        }
    }
}

fn unlink(i: usize, c: usize) {
    unsafe {
        let (next, prev) = (&mut *core::ptr::addr_of_mut!(NEXT), &mut *core::ptr::addr_of_mut!(PREV));
        let (head, tail) = (&mut *core::ptr::addr_of_mut!(CL_HEAD), &mut *core::ptr::addr_of_mut!(CL_TAIL));
        match prev[i] {
            0 => head[c] = next[i],
            p => next[p as usize - 1] = next[i],
        }
        match next[i] {
            0 => tail[c] = prev[i],
            n => prev[n as usize - 1] = prev[i],
        }
        CL_N[c] -= 1;
        if HOG as usize == c + 1 && CL_N[c] as usize <= N / 2 {
            HOG = 0;
        }
    }
}

/// Take slot `i`'s used mapping out of the index, its outside port and its client's list.
fn detach(t: &[Entry; N], i: usize) {
    index_remove(t, i);
    unsafe {
        let x = XPORT[i];
        if x >= EXT_BASE {
            OWNER[(x - EXT_BASE) as usize] = 0;
            XPORT[i] = 0;
        }
    }
    unlink(i, unsafe { SLOT_CL[i] } as usize);
}

/// Drop the mapping in slot `i` and free the slot.
fn release(t: &mut [Entry; N], i: usize) {
    detach(t, i);
    t[i] = EMPTY;
    unsafe {
        (*core::ptr::addr_of_mut!(FREE))[NFREE as usize] = i as u16;
        NFREE += 1;
    }
}

/// The slot holding outside port `ext`.
fn slot_of_port(ext: u16) -> Option<usize> {
    let p = ext.checked_sub(EXT_BASE)? as usize;
    (unsafe { OWNER[p] } as usize).checked_sub(1)
}

/// Give slot `i` an unused outside port. An outside sender cannot predict it from earlier ones: it is SipHash-2-4 of
/// a counter under a key from the TRNG, taken once (`key_once`), so a new flow never waits for the generator. Without
/// a key the search starts at the slot's own number (a mapping is still made: forwarding does not stop).
fn port_take(i: usize) {
    unsafe {
        let mut p = i;
        if KEYED {
            PCTR = PCTR.wrapping_add(1);
            p = (hal::siphash24(PKEY[0], PKEY[1], &PCTR.to_le_bytes()) % PORTS as u64) as usize;
        }
        while OWNER[p] != 0 {
            p = (p + 1) % PORTS;
        }
        OWNER[p] = i as u16 + 1;
        XPORT[i] = EXT_BASE + p as u16;
    }
}

/// A mapping without a packet for this long counts as at rest (`victim`), seconds.
const REST_S: u64 = 5;

/// The slot to reuse on a full table, at most `SWEEP` entries examined: an expired one from the rotating hand; else, of
/// the entries seen, one at rest that was reset or never answered; else the least recently used. So a connection in
/// use stays while an idle one is in reach, whoever holds how many. One exception: while a station holds more than half
/// of the table, the entry is taken from its own oldest, so no station can push the others out, from however many
/// addresses it sends. (Several stations together still can: the table is shared.)
fn victim(t: &[Entry; N], now: u64, st: &mut NatStats, scanned: &mut u32) -> usize {
    let expired = |e: &Entry| now.wrapping_sub(e.last) > timeout(e.proto);
    let rest = ticks_secs(REST_S);
    let rank = |e: &Entry| {
        let done = e.tcp & (TCP_RST_IN | TCP_RST_OUT) != 0 || e.bytes_in == 0;
        (!(done && now.wrapping_sub(e.last) > rest), e.last)
    };
    let (hand, hog) = unsafe { (HAND as usize, HOG as usize) };
    let reach = if hog == 0 { SWEEP } else { SWEEP / 2 };
    let mut pick = hand;
    for k in 0..reach {
        let i = (hand + k) % N;
        *scanned += 1;
        if expired(&t[i]) {
            unsafe { HAND = ((i + 1) % N) as u16 };
            return i;
        }
        if rank(&t[i]) < rank(&t[pick]) {
            pick = i;
        }
    }
    if hog == 0 {
        unsafe { HAND = ((pick + 1) % N) as u16 };
        st.table_evict += 1;
        return pick;
    }
    unsafe { HAND = ((hand + reach) % N) as u16 };
    let c = hog - 1;
    let mut seen = [0u16; SWEEP / 2];
    let (mut n, mut best) = (0, 0);
    let mut cur = unsafe { CL_HEAD[c] };
    while cur != 0 && n < seen.len() {
        let i = cur as usize - 1;
        seen[n] = i as u16;
        *scanned += 1;
        if rank(&t[i]) < rank(&t[seen[best] as usize]) {
            best = n;
        }
        n += 1;
        cur = unsafe { NEXT[i] };
    }
    // the ones kept go to the young end, so the next search looks further
    for (k, &i) in seen[..n].iter().enumerate() {
        if k != best {
            unlink(i as usize, c);
            link(i as usize, c);
        }
    }
    let i = seen[best] as usize;
    st.table_evict += !expired(&t[i]) as u32;
    i
}

/// Live (not expired at `now`) mappings. Walks the table: for a periodic look, not per packet.
pub fn live_entries(now: u64) -> usize {
    let t = unsafe { &*core::ptr::addr_of!(TABLE) };
    t.iter().filter(|e| e.used && now.wrapping_sub(e.last) <= timeout(e.proto)).count()
}
static mut CSUM_BYTES: u32 = 0;

/// The index's per-boot secret (from the hardware TRNG, taken while the table is empty). Without it the bucket of
/// a mapping is a public function of (protocol, inside address, inside port), and the client chooses its ports: one
/// client could put thousands of mappings into one run of the index, and every lookup that lands there walks it.
static mut HKEY: [u64; 2] = [0; 2];
static mut KEYED: bool = false;
/// The key and the counter of the outside-port draw (`port_take`); set together with `HKEY`.
static mut PKEY: [u64; 2] = [0; 2];
static mut PCTR: u64 = 0;

/// Is the index keyed from the TRNG? (False where there is none, as under QEMU: the mixer is then public.)
pub fn index_keyed() -> bool {
    unsafe { KEYED }
}

/// Take the key once, while no mapping exists (a key change would strand every indexed entry).
fn key_once() {
    // (the TRNG leaf exists on metal only)
    #[cfg(feature = "cm5")]
    unsafe {
        if !KEYED && FRESH == 0 {
            // four words, or none: a generator that fails is asked once, never again per flow
            let mut w = [0u64; 4];
            if w.iter_mut().all(|w| crate::rng200::next_word_strict().map(|r| *w = r).is_some()) {
                HKEY = [w[0], w[1]];
                PKEY = [w[2], w[3]];
                KEYED = true;
            }
        }
    }
}

#[inline]
fn hkey(proto: u8, in_ip: &[u8; 4], in_port: u16) -> usize {
    let k = unsafe { HKEY };
    let mut x = ((proto as u64) << 48 | (in_port as u64) << 32 | u32::from_be_bytes(*in_ip) as u64) ^ k[0];
    // splitmix64 finalizer: every key bit reaches the bucket (see ratelimit::slot) ...
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    // ... and a second keyed round, so the first key word cannot be cancelled by a chosen difference
    x = x.wrapping_add(k[1]);
    x ^= x >> 29;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 32;
    (x as usize) & (HN - 1)
}

/// The entry index for a key, through the hash index (O(1) expected).
fn index_find(t: &[Entry; N], proto: u8, in_ip: &[u8; 4], in_port: u16) -> Option<usize> {
    let h = unsafe { &*core::ptr::addr_of!(HIDX) };
    let mut b = hkey(proto, in_ip, in_port);
    for _ in 0..HN {
        let v = h[b];
        if v == 0 {
            return None;
        }
        let i = v as usize - 1;
        let e = &t[i];
        if e.used && e.proto == proto && e.in_ip == *in_ip && e.in_port == in_port {
            return Some(i);
        }
        b = (b + 1) & (HN - 1);
    }
    None
}

fn index_insert(proto: u8, in_ip: &[u8; 4], in_port: u16, i: usize) {
    let h = unsafe { &mut *core::ptr::addr_of_mut!(HIDX) };
    let mut b = hkey(proto, in_ip, in_port);
    while h[b] != 0 {
        b = (b + 1) & (HN - 1);
    }
    h[b] = (i + 1) as u16;
}

/// Remove entry `i` (whose key is in `t[i]`) from the index — backward-shift deletion, no tombstones.
fn index_remove(t: &[Entry; N], i: usize) {
    let h = unsafe { &mut *core::ptr::addr_of_mut!(HIDX) };
    let e = &t[i];
    let mut b = hkey(e.proto, &e.in_ip, e.in_port);
    let mut n = 0;
    while h[b] != (i + 1) as u16 {
        if h[b] == 0 || n == HN {
            return; // not indexed
        }
        b = (b + 1) & (HN - 1);
        n += 1;
    }
    let mut hole = b;
    let mut j = (hole + 1) & (HN - 1);
    loop {
        let v = h[j];
        if v == 0 {
            break;
        }
        let k = &t[v as usize - 1];
        let home = hkey(k.proto, &k.in_ip, k.in_port);
        // move j back into the hole unless its home lies cyclically in (hole, j]
        let in_range = if hole <= j { home > hole && home <= j } else { home > hole || home <= j };
        if !in_range {
            h[hole] = v;
            hole = j;
        }
        j = (j + 1) & (HN - 1);
    }
    h[hole] = 0;
}

#[derive(Default)]
pub struct NatStats {
    /// u64 (pre-soak finding 4): a u32 wrapped after ~40 h at 30 kpps.
    pub out_fwd: u64,
    pub in_fwd: u64,
    pub out_drop: u32,     // not IPv4 / TTL / unsupported proto / for us
    pub in_drop: u32,      // no matching entry / not for the lease
    pub in_too_big: u32,   // inbound frame > WIFI_MAX_FRAME after trim (dropped)
    pub mss_clamped: u32,
    pub table_alloc: u32,
    pub table_evict: u32,
    /// DNS queries to the AP address forwarded to the upstream resolver.
    pub dns_redirect: u32,
    /// Inbound ICMP errors (unreachable / frag-needed / time-exceeded / param-problem) translated back
    /// to the client whose flow they quote (RFC 5508) — PMTU discovery + traceroute through the NAT.
    pub icmp_err_in: u32,
    /// Audit C2 (2026-12-09): inbound IPv4 fragments for the WAN address, dropped (no reassembly yet). They were
    /// dropped silently; a path that black-holes fragmented UDP (DNSSEC, IKE, some VPNs) is now visible.
    pub in_frag_drop: u32,
    /// Audit F4 (2026-12-10): outbound fragments refused (TCP, out of order, an overlap, no first fragment seen).
    pub out_frag_drop: u32,
    /// Audit F4: fragments forwarded with their first fragment's mapping (both directions; first fragments included).
    pub frag_fwd: u32,
}

#[inline]
fn ticks_secs(s: u64) -> u64 {
    let f: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    f.max(1).saturating_mul(s)
}

/// Idle timeout per proto (seconds) — short, self-reverting (ADR 0023 spirit: state is
/// a bounded cache, never a durable claim).
fn timeout(proto: u8) -> u64 {
    match proto {
        6 => ticks_secs(300),
        17 => ticks_secs(60),
        _ => ticks_secs(30),
    }
}

/// Find or allocate the entry for (proto, in_ip, in_port). Returns the index.
fn lookup_or_alloc(proto: u8, in_if: u8, in_mac: &[u8; 6], in_ip: &[u8; 4], in_port: u16, now: u64, st: &mut NatStats) -> usize {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TABLE) };
    if let Some(i) = index_find(t, proto, in_ip, in_port) {
        t[i].last = now;
        t[i].in_mac = *in_mac;
        t[i].in_if = in_if;
        return i;
    }
    key_once();
    // A NEW flow (once per mapping, not per packet). ADR 0067 E3: no table scan.
    //   1. a slot `flush_wan` released, 2. a slot never used yet, 3. the table is full: `victim`, which looks at no
    //   more than SWEEP entries. A flood of new flows therefore costs a bounded SWEEP entries each (it was
    //   the whole table, 4,096 entries of ~100 bytes, per new flow).
    let mut scanned = 0u32;
    let i = unsafe {
        if NFREE > 0 {
            NFREE -= 1;
            (*core::ptr::addr_of!(FREE))[NFREE as usize] as usize
        } else if (FRESH as usize) < N {
            FRESH += 1;
            FRESH as usize - 1
        } else {
            victim(t, now, st, &mut scanned)
        }
    };
    unsafe {
        if scanned > SCAN_MAX {
            SCAN_MAX = scanned;
        }
    }
    if t[i].used {
        detach(t, i);
    }
    t[i] = Entry { used: true, proto, in_if, in_mac: *in_mac, in_ip: *in_ip, in_port, last: now, dnat_from: [0; 4], remotes: [[0; 4]; REMOTES], rnext: 0, tcp: 0, dnat_to: [0; 4], first: now, dport: 0, bytes_out: 0, bytes_in: 0, wan: [0; 4] };
    index_insert(proto, in_ip, in_port, i);
    port_take(i);
    link(i, station(in_mac));
    st.table_alloc += 1;
    i
}

/// Remember that mapping `i` sent to `remote` (no-op if already known).
fn note_remote(i: usize, remote: &[u8; 4]) {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TABLE) };
    let e = &mut t[i];
    if e.remotes.iter().any(|r| r == remote) {
        return;
    }
    e.remotes[(e.rnext as usize) % REMOTES] = *remote;
    e.rnext = e.rnext.wrapping_add(1);
}

impl Entry {
    fn knows(&self, remote: &[u8]) -> bool {
        self.remotes.iter().any(|r| r[..] == remote[..4] && *r != [0; 4])
    }
}

/// Only a packet from a remote the mapping has sent to counts as use: any other sender cannot keep a mapping alive or
/// off the reuse order by knowing its port.
fn entry_for_ext(proto: u8, ext: u16, remote: &[u8], now: u64) -> Option<Entry> {
    let i = slot_of_port(ext)?;
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TABLE) };
    let e = t[i];
    if !e.used || e.proto != proto || !e.knows(remote) {
        return None;
    }
    if now.wrapping_sub(e.last) > timeout(proto) {
        return None;
    }
    t[i].last = now;
    Some(e)
}

/// Clamp TCP option MSS (kind 2) on a SYN. `tcp` = the TCP header (+options) slice.
/// Runtime MSS ceiling below MSS_CLAMP (0 = none): the WAN sets 1452 when it runs PPPoE (MTU 1492).
static MSS_LIMIT: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);
pub fn set_mss_limit(v: u16) {
    MSS_LIMIT.store(v, core::sync::atomic::Ordering::Relaxed);
}
pub fn mss_limit() -> u16 {
    MSS_LIMIT.load(core::sync::atomic::Ordering::Relaxed)
}
fn mss_ceiling() -> u16 {
    match MSS_LIMIT.load(core::sync::atomic::Ordering::Relaxed) {
        0 => MSS_CLAMP,
        l => l.min(MSS_CLAMP),
    }
}

fn clamp_mss(tcp: &mut [u8], st: &mut NatStats) {
    if tcp.len() < 20 || tcp[13] & 0x02 == 0 {
        return; // not a SYN
    }
    let doff = ((tcp[12] >> 4) as usize) * 4;
    if doff < 20 || doff > tcp.len() {
        return;
    }
    let mut p = 20;
    while p < doff {
        match tcp[p] {
            0 => break,
            1 => p += 1,
            2 if p + 4 <= doff => {
                let mss = u16::from_be_bytes([tcp[p + 2], tcp[p + 3]]);
                if mss > mss_ceiling() {
                    tcp[p + 2..p + 4].copy_from_slice(&mss_ceiling().to_be_bytes());
                    st.mss_clamped += 1;
                }
                return;
            }
            _ => {
                if p + 1 >= doff {
                    break;
                }
                let l = tcp[p + 1] as usize;
                if l < 2 {
                    break;
                }
                p += l;
            }
        }
    }
}

/// Recompute the IPv4 header checksum and the L4 checksum (TCP/UDP pseudo-header, ICMP
/// plain) over `f` (a complete ethernet frame, IPv4 at 14). `ip_end` bounds the datagram.
fn fix_csums(f: &mut [u8], ihl: usize, ip_end: usize) {
    let proto = f[23];
    f[24] = 0;
    f[25] = 0;
    let ipc = inet_csum(&f[14..14 + ihl], 0);
    f[24..26].copy_from_slice(&ipc.to_be_bytes());
    let l4 = 14 + ihl;
    if l4 > ip_end {
        return;
    }
    let l4len = (ip_end - l4) as u16;
    unsafe { CSUM_BYTES = (ip_end - 14) as u32 };
    let mut sip = [0u8; 4];
    sip.copy_from_slice(&f[26..30]);
    let mut dip = [0u8; 4];
    dip.copy_from_slice(&f[30..34]);
    match proto {
        6 if l4 + 20 <= ip_end => {
            f[l4 + 16] = 0;
            f[l4 + 17] = 0;
            let c = inet_csum(&f[l4..ip_end], pseudo_sum(&sip, &dip, 6, l4len));
            f[l4 + 16..l4 + 18].copy_from_slice(&c.to_be_bytes());
        }
        17 if l4 + 8 <= ip_end => {
            let had = f[l4 + 6] != 0 || f[l4 + 7] != 0;
            if had {
                f[l4 + 6] = 0;
                f[l4 + 7] = 0;
                let mut c = inet_csum(&f[l4..ip_end], pseudo_sum(&sip, &dip, 17, l4len));
                if c == 0 {
                    c = 0xffff;
                }
                f[l4 + 6..l4 + 8].copy_from_slice(&c.to_be_bytes());
            }
        }
        1 if l4 + 8 <= ip_end => {
            f[l4 + 2] = 0;
            f[l4 + 3] = 0;
            let c = inet_csum(&f[l4..ip_end], 0);
            f[l4 + 2..l4 + 4].copy_from_slice(&c.to_be_bytes());
        }
        _ => {}
    }
}

/// ADR 0067 E4 — the per-packet checksum fix-up, incremental (RFC 1624). `f` is the frame as received
/// (its checksums as the sender wrote them), `out` the rewritten copy. Only the 16-bit words the NAT
/// rewrote are summed: the TTL word and the addresses for the IPv4 header; the addresses (pseudo
/// header), the ports and, on a SYN, the TCP options (the MSS clamp) for TCP; addresses and ports for
/// UDP (a zero UDP checksum stays zero); the echo id for ICMP. `fix_csums` re-summed the whole
/// datagram per packet; it stays as the self-test oracle and for the rare ICMP-error translation.
/// A checksum that was wrong on arrival stays wrong: the receiver drops it, as without a NAT.
fn fix_csums_incr(f: &[u8], out: &mut [u8], ihl: usize, ip_end: usize) {
    let mut c = u16::from_be_bytes([f[24], f[25]]);
    c = csum_adjust(c, &f[22..24], &out[22..24]);
    c = csum_adjust(c, &f[26..34], &out[26..34]);
    out[24..26].copy_from_slice(&c.to_be_bytes());
    let mut summed = 10usize;
    let l4 = 14 + ihl;
    match f[23] {
        6 if l4 + 20 <= ip_end => {
            let mut c = u16::from_be_bytes([f[l4 + 16], f[l4 + 17]]);
            c = csum_adjust(c, &f[26..34], &out[26..34]);
            c = csum_adjust(c, &f[l4..l4 + 4], &out[l4..l4 + 4]);
            summed += 12;
            let doff = ((f[l4 + 12] >> 4) as usize) * 4;
            if f[l4 + 13] & 0x02 != 0 && doff > 20 && l4 + doff <= ip_end {
                c = csum_adjust(c, &f[l4 + 20..l4 + doff], &out[l4 + 20..l4 + doff]);
                summed += doff - 20;
            }
            out[l4 + 16..l4 + 18].copy_from_slice(&c.to_be_bytes());
        }
        17 if l4 + 8 <= ip_end => {
            let had = u16::from_be_bytes([f[l4 + 6], f[l4 + 7]]);
            if had != 0 {
                let mut c = csum_adjust(had, &f[26..34], &out[26..34]);
                c = csum_adjust(c, &f[l4..l4 + 4], &out[l4..l4 + 4]);
                if c == 0 {
                    c = 0xffff;
                }
                out[l4 + 6..l4 + 8].copy_from_slice(&c.to_be_bytes());
                summed += 12;
            }
        }
        1 if l4 + 8 <= ip_end => {
            let c = csum_adjust(u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]), &f[l4 + 4..l4 + 6], &out[l4 + 4..l4 + 6]);
            out[l4 + 2..l4 + 4].copy_from_slice(&c.to_be_bytes());
            summed += 2;
        }
        _ => {}
    }
    unsafe { CSUM_BYTES = summed as u32 };
}

// ---- IPv4 fragments through the NAT (audit F4, 2026-12-10) ------------------------------------------------------
// Fragments were dropped in both directions (counted since C2): fragmented UDP (large DNS / DNSSEC answers, IKE, some
// VPNs and games) black-holed. Now a fragmented UDP datagram or ICMP echo passes WITHOUT reassembly:
// - the FIRST fragment (offset 0, MF) takes the normal path: it holds the whole L4 header, so the mapping, the port
//   rewrite and the incremental checksums are exactly an unfragmented packet's (the UDP checksum lives in it; the
//   address / port deltas need no payload). Its (direction, source, destination, protocol, IP id) is remembered with
//   the translation and the next expected offset;
// - a LATER fragment is forwarded only when it continues that datagram: same key, offset == the next expected one.
//   Only the addresses, the TTL and the IP header checksum change.
// Strictly in order, no gaps, no overlaps: an overlapping or out-of-order fragment (teardrop-style evasion, or a
// last-first sender) is dropped and counted, and so is the rest of that datagram. A fragment whose first fragment
// was refused (policy, IDS, no mapping) finds no entry. TCP fragments stay dropped: fragmented TCP is rare (DF is
// the rule) and forwarding it would let a signature be split across fragments the IDS reads one at a time.
// Not for the tunnel path or IPv6 (which is routed, not NATed).
const FRAG_N: usize = 32;
const FRAG_SECS: u64 = 10;
#[derive(Clone, Copy)]
struct FragTrack {
    used: bool,
    out: bool,
    proto: u8,
    src: [u8; 4],
    dst: [u8; 4],
    id: u16,
    /// Next expected fragment offset, in 8-byte units.
    next: u16,
    exp: u64,
    /// Outbound: the destination after a DNS redirect (zero = unchanged). Inbound: the inside client's address.
    ip: [u8; 4],
    /// Inbound: the source the client must see (the AP address after a DNS redirect; zero = unchanged).
    from: [u8; 4],
    mac: [u8; 6],
    in_if: u8,
}
const FRAG0: FragTrack = FragTrack { used: false, out: false, proto: 0, src: [0; 4], dst: [0; 4], id: 0, next: 0, exp: 0, ip: [0; 4], from: [0; 4], mac: [0; 6], in_if: 0 };
// SAFETY: the NAT's single writer (the forwarding path on core 0), as TABLE.
static mut FRAGS: [FragTrack; FRAG_N] = [FRAG0; FRAG_N];
fn frags() -> &'static mut [FragTrack; FRAG_N] {
    unsafe { &mut *core::ptr::addr_of_mut!(FRAGS) }
}

// SAFETY: the NAT's single writer, as FRAGS.
static mut FRAG_OVERLAPS: u32 = 0;
/// Later fragments refused because they overlapped bytes of their datagram already forwarded (audit E4). The
/// caller compares it around a NAT call to raise the event for that frame.
pub fn frag_overlaps() -> u32 {
    unsafe { FRAG_OVERLAPS }
}

/// (offset in 8-byte units, more-fragments) of an IPv4 frame already known to be at least 34 bytes.
fn frag_bits(f: &[u8]) -> (u16, bool) {
    let v = u16::from_be_bytes([f[20], f[21]]);
    (v & 0x1fff, v & 0x2000 != 0)
}

/// Where the later fragments of a datagram go (the `ip`, `from`, `mac` and `in_if` fields of [`FragTrack`]).
struct FragTo {
    ip: [u8; 4],
    from: [u8; 4],
    mac: [u8; 6],
    in_if: u8,
}

/// Remember a forwarded FIRST fragment. `f` is the frame as received (the key is pre-translation).
fn frag_note(f: &[u8], out: bool, ihl: usize, ip_end: usize, to: FragTo, now: u64) {
    let t = frags();
    let key = |e: &FragTrack| e.used && e.out == out && e.proto == f[23] && e.id == u16::from_be_bytes([f[18], f[19]]) && e.src == f[26..30] && e.dst == f[30..34];
    let i = match t.iter().position(key) {
        Some(i) => i,
        None => match t.iter().position(|e| !e.used || e.exp <= now) {
            Some(i) => i,
            None => (0..FRAG_N).min_by_key(|&i| t[i].exp).unwrap_or(0),
        },
    };
    let mut e = FRAG0;
    e.used = true;
    e.out = out;
    e.proto = f[23];
    e.src.copy_from_slice(&f[26..30]);
    e.dst.copy_from_slice(&f[30..34]);
    e.id = u16::from_be_bytes([f[18], f[19]]);
    e.next = ((ip_end - 14 - ihl) / 8) as u16;
    e.exp = now.saturating_add(ticks_secs(FRAG_SECS));
    e.ip = to.ip;
    e.from = to.from;
    e.mac = to.mac;
    e.in_if = to.in_if;
    t[i] = e;
}

/// A first fragment the NAT may carry: UDP or ICMP only, a payload of whole 8-byte units (RFC 791) that holds the L4
/// header, and nothing cut off by the frame.
fn frag_first_ok(f: &[u8], ihl: usize, ip_end: usize) -> bool {
    let tot = u16::from_be_bytes([f[16], f[17]]) as usize;
    let pl = tot.saturating_sub(ihl);
    matches!(f[23], 17 | 1) && 14 + tot == ip_end && pl >= 8 && pl.is_multiple_of(8)
}

/// A later fragment: the entry it continues (consumed or advanced), or None (dropped by the caller, counted).
fn frag_next(f: &[u8], out: bool, ihl: usize, now: u64) -> Option<FragTrack> {
    let tot = u16::from_be_bytes([f[16], f[17]]) as usize;
    if 14 + tot > f.len() || tot <= ihl {
        return None;
    }
    let pl = tot - ihl;
    let (off, mf) = frag_bits(f);
    let t = frags();
    let i = t.iter().position(|e| e.used && e.out == out && e.proto == f[23] && e.id == u16::from_be_bytes([f[18], f[19]]) && e.src == f[26..30] && e.dst == f[30..34])?;
    let e = t[i];
    // in order, no overlap, no gap; every fragment but the last is whole 8-byte units; never past 65,535 bytes
    let ok = e.exp > now && off == e.next && (!mf || pl.is_multiple_of(8)) && (off as usize) * 8 + pl + ihl <= 65_535;
    if e.exp > now && off < e.next {
        // audit E4: this fragment starts inside bytes already forwarded (an overlap, or a replay): counted apart
        // from the other refusals so the caller can record it (`frag_overlaps`). The refusal itself is unchanged.
        unsafe { FRAG_OVERLAPS = FRAG_OVERLAPS.wrapping_add(1) };
    }
    if !ok {
        t[i].used = false; // the datagram cannot complete: forget it (its remaining fragments find no entry)
        return None;
    }
    if mf {
        t[i].next = off + (pl / 8) as u16;
    } else {
        t[i].used = false;
    }
    Some(e)
}

/// The IPv4 header checksum after a TTL / address rewrite (a later fragment has no L4 header to touch).
fn fix_ip_csum_incr(f: &[u8], out: &mut [u8]) {
    let mut c = u16::from_be_bytes([f[24], f[25]]);
    c = csum_adjust(c, &f[22..24], &out[22..24]);
    c = csum_adjust(c, &f[26..34], &out[26..34]);
    out[24..26].copy_from_slice(&c.to_be_bytes());
}

/// Parse an IPv4 frame, fragments included: (ihl, ip_end bounded by the frame, proto). None if not IPv4 / truncated.
fn parse_v4f(f: &[u8]) -> Option<(usize, usize, u8)> {
    if f.len() < 34 || f[12] != 0x08 || f[13] != 0x00 || f[14] >> 4 != 4 {
        return None;
    }
    let ihl = ((f[14] & 0x0f) as usize) * 4;
    if ihl < 20 || 14 + ihl > f.len() {
        return None;
    }
    let tot = u16::from_be_bytes([f[16], f[17]]) as usize;
    if tot < ihl {
        return None;
    }
    Some((ihl, (14 + tot).min(f.len()), f[23]))
}

/// Parse an IPv4 frame: (ihl, ip_end bounded by the frame, proto). None if not IPv4 /
/// truncated / fragmented (the callers that carry fragments use `parse_v4f`).
#[allow(dead_code)]
fn parse_v4(f: &[u8]) -> Option<(usize, usize, u8)> {
    if f.len() < 34 || f[12] != 0x08 || f[13] != 0x00 || f[14] >> 4 != 4 {
        return None;
    }
    let ihl = ((f[14] & 0x0f) as usize) * 4;
    if ihl < 20 || 14 + ihl > f.len() {
        return None;
    }
    let tot = u16::from_be_bytes([f[16], f[17]]) as usize;
    if tot < ihl {
        return None;
    }
    let ip_end = (14 + tot).min(f.len());
    let flags_frag = u16::from_be_bytes([f[20], f[21]]);
    if flags_frag & 0x3fff != 0 {
        return None; // MF set or a non-zero fragment offset
    }
    Some((ihl, ip_end, f[23]))
}

/// OUTBOUND (inside → WAN): rewrite a client frame into `out` addressed to the gateway,
/// sourced from the lease. Returns the frame length to transmit on end0, or None (not
/// NATable: not IPv4, TTL exhausted, unsupported proto, or destined for our own subnet).
pub fn outbound(f: &[u8], in_if: u8, inside_net: &[u8; 3], wan_ip: &[u8; 4], wan_mac: &[u8; 6], gw_mac: &[u8; 6], out: &mut [u8], now: u64, st: &mut NatStats) -> Option<usize> {
    outbound_redirect(f, in_if, inside_net, None, wan_ip, wan_mac, gw_mac, out, now, st)
}

/// `outbound` plus the AP's DNS service: a UDP query to `dns.0` (the AP's own address, which the
/// AP's DHCP advertises as the resolver) port 53 is forwarded to `dns.1` (the upstream resolver
/// from the WAN lease) through the same SNAT, and the entry remembers it so `inbound` restores
/// the AP address as the reply's source. Every gate before NAT (lease binding, IDS verdict) has
/// already run on the client's original frame.
pub fn outbound_redirect(f: &[u8], in_if: u8, inside_net: &[u8; 3], dns: Option<(&[u8; 4], &[u8; 4])>, wan_ip: &[u8; 4], wan_mac: &[u8; 6], gw_mac: &[u8; 6], out: &mut [u8], now: u64, st: &mut NatStats) -> Option<usize> {
    let (ihl, ip_end, proto) = match parse_v4f(f) {
        Some(t) => t,
        None => {
            st.out_drop += 1;
            return None;
        }
    };
    let (foff, fmf) = frag_bits(f);
    if foff != 0 {
        // audit F4: a later fragment follows its first fragment's translation (addresses + TTL only)
        let ok = f[30..33] != inside_net[..] && f[22] > 1 && ip_end <= out.len();
        let Some(e) = (if ok { frag_next(f, true, ihl, now) } else { None }) else {
            st.out_frag_drop = st.out_frag_drop.wrapping_add(1);
            st.out_drop += 1;
            return None;
        };
        out[..ip_end].copy_from_slice(&f[..ip_end]);
        out[0..6].copy_from_slice(gw_mac);
        out[6..12].copy_from_slice(wan_mac);
        out[22] -= 1;
        out[26..30].copy_from_slice(wan_ip);
        if e.ip != [0; 4] {
            out[30..34].copy_from_slice(&e.ip);
        }
        fix_ip_csum_incr(f, out);
        st.out_fwd += 1;
        st.frag_fwd = st.frag_fwd.wrapping_add(1);
        return Some(ip_end);
    }
    if fmf && !frag_first_ok(f, ihl, ip_end) {
        st.out_frag_drop = st.out_frag_drop.wrapping_add(1);
        st.out_drop += 1;
        return None;
    }
    let l4p = 14 + ihl;
    let redirect = match dns {
        // F-10 (operator 2026-12-26): DNS over TCP asked of the AP goes the same way as UDP, so a client whose UDP
        // answer was truncated has its TCP fallback (it used to be dropped as a local-subnet destination)
        Some((ap_ip, resolver)) if (proto == 17 || proto == 6) && f[30..34] == ap_ip[..] && l4p + 4 <= ip_end
            && u16::from_be_bytes([f[l4p + 2], f[l4p + 3]]) == 53 => Some((*ap_ip, *resolver)),
        _ => None,
    };
    if redirect.is_none() && (f[30..33] == inside_net[..] || f[30..34] == [255; 4] || f[30] >= 224 || f[22] <= 1) {
        st.out_drop += 1;
        return None; // local subnet / broadcast / multicast / TTL exhausted
    }
    if ip_end > out.len() {
        st.out_drop += 1;
        return None;
    }
    let l4 = 14 + ihl;
    let in_port = match proto {
        // audit C3 (2026-12-09): TCP needs its full 20-byte header - an 8..19-byte one had its ports rewritten but its
        // checksum skipped (fix_csums_incr adjusts TCP only when l4 + 20 fits), so a stale checksum left the device
        6 if l4 + 20 <= ip_end => u16::from_be_bytes([f[l4], f[l4 + 1]]),
        17 if l4 + 8 <= ip_end => u16::from_be_bytes([f[l4], f[l4 + 1]]),
        1 if l4 + 8 <= ip_end && f[l4] == 8 => u16::from_be_bytes([f[l4 + 4], f[l4 + 5]]), // echo request id
        _ => {
            st.out_drop += 1;
            return None;
        }
    };
    let mut in_mac = [0u8; 6];
    in_mac.copy_from_slice(&f[6..12]);
    let mut in_ip = [0u8; 4];
    in_ip.copy_from_slice(&f[26..30]);
    if f[22] <= 1 {
        st.out_drop += 1;
        return None;
    }
    let idx = lookup_or_alloc(proto, in_if, &in_mac, &in_ip, in_port, now, st);
    let ext = unsafe { XPORT[idx] };
    unsafe {
        let t = &mut *core::ptr::addr_of_mut!(TABLE);
        t[idx].dnat_from = match redirect { Some((ap, _)) => ap, None => [0; 4] };
        t[idx].dnat_to = match redirect { Some((_, r)) => r, None => [0; 4] };
        t[idx].wan = *wan_ip;
    }

    out[..ip_end].copy_from_slice(&f[..ip_end]);
    out[0..6].copy_from_slice(gw_mac);
    out[6..12].copy_from_slice(wan_mac);
    out[22] -= 1; // TTL
    out[26..30].copy_from_slice(wan_ip);
    if let Some((_, resolver)) = redirect {
        out[30..34].copy_from_slice(&resolver);
        st.dns_redirect += 1;
    }
    match proto {
        6 => {
            out[l4..l4 + 2].copy_from_slice(&ext.to_be_bytes());
            clamp_mss(&mut out[l4..ip_end], st);
        }
        17 => out[l4..l4 + 2].copy_from_slice(&ext.to_be_bytes()),
        _ => out[l4 + 4..l4 + 6].copy_from_slice(&ext.to_be_bytes()),
    }
    {
        let mut d = [0u8; 4];
        d.copy_from_slice(&out[30..34]);
        note_remote(idx, &d);
        let t = unsafe { &mut *core::ptr::addr_of_mut!(TABLE) };
        let e = &mut t[idx];
        if e.dport == 0 && proto != 1 {
            e.dport = u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]);
        }
        e.bytes_out += (ip_end - 14) as u64;
        if proto == 6 && l4 + 14 <= ip_end && f[l4 + 13] & 0x04 != 0 {
            e.tcp |= TCP_RST_OUT;
        }
    }
    fix_csums_incr(f, out, ihl, ip_end);
    if fmf {
        let to = match redirect { Some((_, r)) => r, None => [0; 4] };
        frag_note(f, true, ihl, ip_end, FragTo { ip: to, from: [0; 4], mac: [0; 6], in_if }, now);
        st.frag_fwd = st.frag_fwd.wrapping_add(1);
    }
    st.out_fwd += 1;
    Some(ip_end)
}

/// INBOUND (WAN → inside): a frame received on end0 for the lease. Rewrites it into `out`
/// addressed to the inside client (from the table) and sourced from that link's MAC
/// (`inside_macs[in_if]`). Returns (frame length, inside link id), or None (not for us /
/// no entry). The CALLER enforces the per-link size cap (the WiFi leg carries ≤
/// `WIFI_MAX_FRAME`; eth1 a full MTU) and counts `in_too_big`.
pub fn inbound(f: &[u8], wan_ip: &[u8; 4], wan_mac: &[u8; 6], inside_macs: [&[u8; 6]; 2], out: &mut [u8], now: u64, st: &mut NatStats) -> Option<(usize, u8)> {
    if f.len() < 14 || (f[0..6] != wan_mac[..]) {
        return None; // promiscuous GEM: not addressed to us (no stat — that's the wire's noise)
    }
    let (ihl, ip_end, proto) = parse_v4f(f)?;
    if f[30..34] != wan_ip[..] {
        return None;
    }
    let (foff, fmf) = frag_bits(f);
    if foff != 0 {
        // audit F4: a later fragment follows its first fragment's translation (addresses + TTL only)
        let ok = f[22] > 1 && ip_end <= out.len();
        let Some(e) = (if ok { frag_next(f, false, ihl, now) } else { None }) else {
            st.in_frag_drop = st.in_frag_drop.wrapping_add(1); // audit C2: counted, never silent
            return None;
        };
        out[..ip_end].copy_from_slice(&f[..ip_end]);
        out[0..6].copy_from_slice(&e.mac);
        out[6..12].copy_from_slice(inside_macs[(e.in_if as usize).min(1)]);
        out[22] -= 1;
        out[30..34].copy_from_slice(&e.ip);
        if e.from != [0; 4] {
            out[26..30].copy_from_slice(&e.from);
        }
        fix_ip_csum_incr(f, out);
        st.in_fwd += 1;
        st.frag_fwd = st.frag_fwd.wrapping_add(1);
        return Some((ip_end, e.in_if));
    }
    // a first fragment: UDP / ICMP echo only (an ICMP error is never carried in pieces: its checksum covers all of it)
    if fmf && (!frag_first_ok(f, ihl, ip_end) || (proto == 1 && 14 + ihl < ip_end && f[14 + ihl] != 0)) {
        st.in_frag_drop = st.in_frag_drop.wrapping_add(1);
        return None;
    }
    if f[22] <= 1 || ip_end > out.len() {
        st.in_drop += 1;
        return None;
    }
    let l4 = 14 + ihl;
    // RFC 5508 §7: an ICMP ERROR quoting one of OUR outbound packets (quoted source = the NAT address,
    // quoted source port / echo id = a session) goes back to that client with the outer destination AND
    // the quoted source address/port translated — otherwise "fragmentation needed" never reaches the
    // client (PMTU black hole: metal 2026-11-06, a 1448-B segment retransmitted until the client's own
    // heuristic shrank it), traceroute never sees time-exceeded, and UDP waits instead of failing fast.
    if proto == 1 && l4 + 8 <= ip_end && matches!(f[l4], 3 | 11 | 12) {
        let q = l4 + 8;
        if q + 20 > ip_end || f[q] >> 4 != 4 {
            st.in_drop += 1;
            return None;
        }
        let qihl = ((f[q] & 0x0f) as usize) * 4;
        let ql4 = q + qihl;
        if qihl < 20 || ql4 + 8 > ip_end || f[q + 12..q + 16] != wan_ip[..] {
            st.in_drop += 1;
            return None;
        }
        let qproto = f[q + 9];
        let qext = match qproto {
            6 | 17 => u16::from_be_bytes([f[ql4], f[ql4 + 1]]),
            1 if f[ql4] == 8 => u16::from_be_bytes([f[ql4 + 4], f[ql4 + 5]]),
            _ => {
                st.in_drop += 1;
                return None;
            }
        };
        let e = match entry_for_ext(qproto, qext, &f[q + 16..q + 20], now) {
            Some(e) => e, // the quoted packet went to a remote we talked to
            _ => {
                st.in_drop += 1;
                return None;
            }
        };
        let inside_mac = inside_macs[(e.in_if as usize).min(1)];
        out[..ip_end].copy_from_slice(&f[..ip_end]);
        out[0..6].copy_from_slice(&e.in_mac);
        out[6..12].copy_from_slice(inside_mac);
        out[22] -= 1;
        out[30..34].copy_from_slice(&e.in_ip); // outer destination -> the client
        out[q + 12..q + 16].copy_from_slice(&e.in_ip); // quoted source -> the client
        match qproto {
            6 | 17 => out[ql4..ql4 + 2].copy_from_slice(&e.in_port.to_be_bytes()),
            _ => out[ql4 + 4..ql4 + 6].copy_from_slice(&e.in_port.to_be_bytes()),
        }
        // DNS-redirected session: the client sent to the AP, not to the resolver — quote what IT sent
        // (peer review SEC-P2), or its stack cannot match the error to the query.
        if e.dnat_from != [0; 4] && (qproto == 17 || qproto == 6) && u16::from_be_bytes([f[ql4 + 2], f[ql4 + 3]]) == 53 && f[q + 16..q + 20] == e.dnat_to {
            out[q + 16..q + 20].copy_from_slice(&e.dnat_from);
        }
        // audit C7 (2026-12-09): the quoted L4 checksum follows the rewrite when it was quoted (UDP and ICMP always fit
        // in the 8 quoted bytes; TCP when the router quoted 18+): a client stack that checks it (RFC 5508 §7) would
        // otherwise drop the error. UDP checksum 0 = none.
        let ck = match qproto {
            17 => Some(ql4 + 6),
            6 if ql4 + 18 <= ip_end => Some(ql4 + 16),
            1 => Some(ql4 + 2),
            _ => None,
        };
        if let Some(k) = ck {
            let c0 = u16::from_be_bytes([f[k], f[k + 1]]);
            if !(qproto == 17 && c0 == 0) {
                let mut c = c0;
                if qproto != 1 {
                    c = csum_adjust(c, &f[q + 12..q + 20], &out[q + 12..q + 20]); // pseudo-header addresses
                    c = csum_adjust(c, &f[ql4..ql4 + 2], &out[ql4..ql4 + 2]);
                } else {
                    c = csum_adjust(c, &f[ql4 + 4..ql4 + 6], &out[ql4 + 4..ql4 + 6]); // echo id
                }
                if qproto == 17 && c == 0 {
                    c = 0xffff;
                }
                out[k..k + 2].copy_from_slice(&c.to_be_bytes());
            }
        }
        // quoted IP header checksum
        out[q + 10] = 0;
        out[q + 11] = 0;
        let qc = inet_csum(&out[q..q + qihl], 0);
        out[q + 10..q + 12].copy_from_slice(&qc.to_be_bytes());
        fix_csums(out, ihl, ip_end); // outer IP + the whole ICMP message
        st.in_fwd += 1;
        st.icmp_err_in += 1;
        return Some((ip_end, e.in_if));
    }
    let ext = match proto {
        6 if l4 + 20 <= ip_end => u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]), // audit C3: the full TCP header
        17 if l4 + 8 <= ip_end => u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]),
        1 if l4 + 8 <= ip_end && f[l4] == 0 => u16::from_be_bytes([f[l4 + 4], f[l4 + 5]]), // echo reply id
        _ => {
            st.in_drop += 1;
            return None;
        }
    };
    let e = match entry_for_ext(proto, ext, &f[26..30], now) {
        Some(e) => e,
        _ => {
            st.in_drop += 1;
            return None;
        }
    };
    let inside_mac = inside_macs[(e.in_if as usize).min(1)];
    // Trim to the IPv4 total length: the GEM hands us the FCS too.
    out[..ip_end].copy_from_slice(&f[..ip_end]);
    out[0..6].copy_from_slice(&e.in_mac);
    out[6..12].copy_from_slice(inside_mac);
    out[22] -= 1;
    out[30..34].copy_from_slice(&e.in_ip);
    match proto {
        6 => {
            out[l4 + 2..l4 + 4].copy_from_slice(&e.in_port.to_be_bytes());
            clamp_mss(&mut out[l4..ip_end], st); // SYN-ACK: keep the client's segments small too
        }
        17 => out[l4 + 2..l4 + 4].copy_from_slice(&e.in_port.to_be_bytes()),
        _ => out[l4 + 4..l4 + 6].copy_from_slice(&e.in_port.to_be_bytes()),
    }
    // DNS redirect: the client asked the AP — the answer must come FROM the AP.
    if e.dnat_from != [0; 4] && (proto == 17 || proto == 6) && u16::from_be_bytes([f[l4], f[l4 + 1]]) == 53 {
        out[26..30].copy_from_slice(&e.dnat_from);
    }
    fix_csums_incr(f, out, ihl, ip_end);
    if fmf {
        let from = if out[26..30] != f[26..30] { [out[26], out[27], out[28], out[29]] } else { [0; 4] };
        frag_note(f, false, ihl, ip_end, FragTo { ip: e.in_ip, from, mac: e.in_mac, in_if: e.in_if }, now);
        st.frag_fwd = st.frag_fwd.wrapping_add(1);
    }
    if let Some(i) = slot_of_port(ext) {
        let e = unsafe { &mut (*core::ptr::addr_of_mut!(TABLE))[i] };
        e.bytes_in += (ip_end - 14) as u64;
        if proto == 6 && l4 + 14 <= ip_end {
            let fl = f[l4 + 13];
            if fl & 0x12 == 0x12 {
                e.tcp |= TCP_SYNACK_IN;
            }
            if fl & 0x04 != 0 {
                e.tcp |= TCP_RST_IN;
            }
        }
    }
    st.in_fwd += 1;
    Some((ip_end, e.in_if))
}

/// Sealed-config step 9 (live WAN change): drop every mapping translated to the OLD WAN address — the flows through
/// it are dead anyway (the upstream no longer routes it to us), and a stale mapping must not answer on the new one.
/// Mappings made on another address are kept. Returns the number removed.
pub fn flush_wan(old: [u8; 4]) -> usize {
    if old == [0; 4] {
        return 0;
    }
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TABLE) };
    let mut n = 0;
    for i in 0..N {
        if t[i].used && t[i].wan == old {
            release(t, i);
            n += 1;
        }
    }
    n
}

/// `[P-nat-frag]` (audit F4): a fragmented UDP datagram through the NAT both ways without reassembly — the first
/// fragment maps as an unfragmented packet, later ones follow it in order; overlap / out of order / TCP / a missing
/// first fragment are dropped and counted. Leaves no entries.
#[cfg(not(feature = "cm5"))]
pub fn frag_selftest() -> bool {
    let wan_ip = [192u8, 0, 2, 9];
    let (wan_mac, gw_mac, ap_mac, cl_mac) = ([2u8, 0, 0, 0, 0, 9], [2u8, 0, 0, 0, 0, 1], [2u8, 0, 0, 0, 0, 2], [2u8, 0, 0, 0, 0, 0x77]);
    let inside = [10u8, 99, 0];
    let (cl_ip, srv) = ([10u8, 99, 0, 77], [203u8, 0, 113, 5]);
    let now = ticks_secs(1000);
    let mut st = NatStats::default();
    // one IPv4 fragment: `payload` bytes at `off8`; a first UDP fragment carries the UDP header (sport, dport, len, csum)
    let mk = |f: &mut [u8; 600], src: [u8; 4], dst: [u8; 4], dmac: [u8; 6], smac: [u8; 6], proto: u8, id: u16, off8: u16, mf: bool, payload: usize, ports: Option<(u16, u16)>| -> usize {
        *f = [0; 600];
        f[0..6].copy_from_slice(&dmac);
        f[6..12].copy_from_slice(&smac);
        f[12] = 0x08;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&((20 + payload) as u16).to_be_bytes());
        f[18..20].copy_from_slice(&id.to_be_bytes());
        f[20..22].copy_from_slice(&(off8 | if mf { 0x2000 } else { 0 }).to_be_bytes());
        f[22] = 64;
        f[23] = proto;
        f[26..30].copy_from_slice(&src);
        f[30..34].copy_from_slice(&dst);
        for i in 0..payload {
            f[34 + i] = (i as u8) ^ (off8 as u8);
        }
        if let Some((sp, dp)) = ports {
            f[34..36].copy_from_slice(&sp.to_be_bytes());
            f[36..38].copy_from_slice(&dp.to_be_bytes());
            f[38..40].copy_from_slice(&1208u16.to_be_bytes());
            f[40..42].copy_from_slice(&0x1234u16.to_be_bytes());
        }
        let c = inet_csum(&f[14..34], 0);
        f[24..26].copy_from_slice(&c.to_be_bytes());
        34 + payload
    };
    let ip_ok = |o: &[u8]| inet_csum(&o[14..34], 0) == 0;
    let (mut f, mut o) = ([0u8; 600], [0u8; 600]);
    // 1. outbound: three fragments of one datagram (400 + 400 + 400 bytes of IP payload), in order
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x4242, 0, true, 400, Some((5000, 4500)));
    let a = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st);
    let ext = u16::from_be_bytes([o[34], o[35]]);
    let first_out = a == Some(n) && o[26..30] == wan_ip && ext >= EXT_BASE && o[20] & 0x20 != 0 && ip_ok(&o) && o[42..n] == f[42..n];
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x4242, 50, true, 400, None);
    let b = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st);
    let mid_out = b == Some(n) && o[26..30] == wan_ip && o[30..34] == srv && o[0..6] == gw_mac && o[22] == 63 && ip_ok(&o) && o[34..n] == f[34..n] && o[20..22] == f[20..22];
    // an overlap (offset 60 after 400 + 400 bytes = 100 units) and a replay of the middle fragment: refused
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x4242, 60, true, 400, None);
    let overlap = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st).is_none();
    // ... and the datagram is forgotten: its real last fragment no longer passes
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x4242, 100, false, 400, None);
    let forgotten = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st).is_none();
    // a complete second datagram: first, last
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x4243, 0, true, 400, Some((5000, 4500)));
    let c1 = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st).is_some();
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x4243, 50, false, 133, None);
    let c2 = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st) == Some(n) && ip_ok(&o);
    let again = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st).is_none(); // consumed
    // 2. refused: a later fragment with no first one; out of order (last before first); a TCP fragment; a first
    //    fragment whose payload is not whole 8-byte units; one that outlived its entry
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x5000, 50, false, 100, None);
    let orphan = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st).is_none();
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 6, 0x5001, 0, true, 400, Some((5000, 443)));
    let tcp = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st).is_none();
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x5002, 0, true, 203, Some((5000, 4500)));
    let odd = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st).is_none();
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x5003, 0, true, 400, Some((5000, 4500)));
    let _ = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st);
    let n = mk(&mut f, cl_ip, srv, ap_mac, cl_mac, 17, 0x5003, 50, false, 100, None);
    let stale = outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now + ticks_secs(FRAG_SECS + 1), &mut st).is_none();
    // 3. inbound: the server's fragmented answer to the mapping, back to the client
    let n = mk(&mut f, srv, wan_ip, wan_mac, gw_mac, 17, 0x7001, 0, true, 400, Some((4500, ext)));
    let r1 = inbound(&f[..n], &wan_ip, &wan_mac, [&ap_mac, &ap_mac], &mut o, now, &mut st);
    let first_in = r1 == Some((n, 0)) && o[30..34] == cl_ip && o[0..6] == cl_mac && u16::from_be_bytes([o[36], o[37]]) == 5000 && ip_ok(&o);
    let n = mk(&mut f, srv, wan_ip, wan_mac, gw_mac, 17, 0x7001, 50, false, 77, None);
    let r2 = inbound(&f[..n], &wan_ip, &wan_mac, [&ap_mac, &ap_mac], &mut o, now, &mut st);
    let last_in = r2 == Some((n, 0)) && o[30..34] == cl_ip && o[0..6] == cl_mac && o[6..12] == ap_mac && ip_ok(&o) && o[34..n] == f[34..n];
    // an inbound later fragment from a stranger (no entry) and one to an unknown mapping: dropped, counted
    let d0 = st.in_frag_drop;
    let n = mk(&mut f, [198, 51, 100, 66], wan_ip, wan_mac, gw_mac, 17, 0x7002, 50, false, 77, None);
    let stranger = inbound(&f[..n], &wan_ip, &wan_mac, [&ap_mac, &ap_mac], &mut o, now, &mut st).is_none() && st.in_frag_drop == d0 + 1;
    let counted = st.frag_fwd == 7 && st.out_frag_drop == 7;
    // leave nothing behind
    for e in frags().iter_mut() {
        *e = FRAG0;
    }
    if let Some(i) = slot_of_port(ext) {
        release(unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }, i);
    }
    let pass = first_out && mid_out && overlap && forgotten && c1 && c2 && again && orphan && tcp && odd && stale && first_in && last_in && stranger && counted;
    crate::_print(format_args!(
        " [P-nat-frag] {} — audit F4, IPv4 fragments through the NAT without reassembly (UDP / ICMP echo): outbound first fragment mapped like a whole packet={} later fragment follows it (addresses + TTL + IP checksum only)={} | refused: overlap={} the rest of that datagram={} a replayed last fragment={} no first fragment={} TCP={} a first fragment not in 8-byte units={} after {} s={} | a second datagram complete={} | inbound answer: first={} last={} a stranger's fragment dropped + counted={} | counters (forwarded {}, outbound refused {})={}\n",
        if pass { "PASS" } else { "FAIL" }, first_out, mid_out, overlap, forgotten, again, orphan, tcp, odd, FRAG_SECS, stale, c1 && c2, first_in, last_in, stranger, st.frag_fwd, st.out_frag_drop, counted));
    pass
}

/// `[P-nat-peers]` — audit F6: one mapping admits inbound from each of the last `REMOTES` addresses it sent to and
/// from nobody else. Leaves no test entries.
pub fn peers_selftest() -> bool {
    let wan_ip = [192u8, 0, 2, 9];
    let (wan_mac, gw_mac, ap_mac, cl_mac) = ([2u8, 0, 0, 0, 0, 9], [2u8, 0, 0, 0, 0, 1], [2u8, 0, 0, 0, 0, 2], [2u8, 0, 0, 0, 0, 0x78]);
    let inside = [10u8, 99, 0];
    let cl_ip = [10u8, 99, 0, 78];
    let now = ticks_secs(2000);
    let mut st = NatStats::default();
    let mk = |f: &mut [u8; 80], src: [u8; 4], dst: [u8; 4], dmac: [u8; 6], smac: [u8; 6], sp: u16, dp: u16| -> usize {
        *f = [0; 80];
        f[0..6].copy_from_slice(&dmac);
        f[6..12].copy_from_slice(&smac);
        f[12] = 0x08;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&48u16.to_be_bytes());
        f[22] = 64;
        f[23] = 17;
        f[26..30].copy_from_slice(&src);
        f[30..34].copy_from_slice(&dst);
        f[34..36].copy_from_slice(&sp.to_be_bytes());
        f[36..38].copy_from_slice(&dp.to_be_bytes());
        f[38..40].copy_from_slice(&28u16.to_be_bytes());
        let c = inet_csum(&f[14..34], 0);
        f[24..26].copy_from_slice(&c.to_be_bytes());
        62
    };
    let peer = |k: u8| [203u8, 0, 113, k];
    let (mut f, mut o) = ([0u8; 80], [0u8; 80]);
    // one client socket (port 6000) sends to REMOTES peers: one mapping, one external port
    let mut ext = 0u16;
    let mut one_map = true;
    for k in 1..=REMOTES as u8 {
        let n = mk(&mut f, cl_ip, peer(k), ap_mac, cl_mac, 6000, 3478);
        one_map &= outbound(&f[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o, now, &mut st) == Some(n);
        let e = u16::from_be_bytes([o[34], o[35]]);
        one_map &= ext == 0 || e == ext;
        ext = e;
    }
    let mut from = |src: [u8; 4], to_ext: u16, st: &mut NatStats| -> bool {
        let n = mk(&mut f, src, wan_ip, wan_mac, gw_mac, 3478, to_ext);
        matches!(inbound(&f[..n], &wan_ip, &wan_mac, [&ap_mac, &ap_mac], &mut o, now, st), Some((_, 0)) if o[30..34] == cl_ip && o[0..6] == cl_mac && u16::from_be_bytes([o[36], o[37]]) == 6000)
    };
    // every one of them is admitted back; a host the client never sent to is not
    let mut all_in = true;
    for k in 1..=REMOTES as u8 {
        all_in &= from(peer(k), ext, &mut st);
    }
    let stranger = !from([198, 51, 100, 66], ext, &mut st);
    // a second socket of the same client talks to another host: that host cannot enter through the first mapping
    let mut g = [0u8; 80];
    let other = [198u8, 51, 100, 7];
    let n = mk(&mut g, cl_ip, other, ap_mac, cl_mac, 6001, 3478);
    let mut o2 = [0u8; 80];
    let second = outbound(&g[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o2, now, &mut st) == Some(n);
    let ext2 = u16::from_be_bytes([o2[34], o2[35]]);
    let no_inherit = second && ext2 != ext && !from(other, ext, &mut st) && !from(peer(1), ext2, &mut st);
    // one peer more than the mapping holds: the oldest is forgotten, the newest and the rest stay
    let n = mk(&mut g, cl_ip, peer(REMOTES as u8 + 1), ap_mac, cl_mac, 6000, 3478);
    let more = outbound(&g[..n], 0, &inside, &wan_ip, &wan_mac, &gw_mac, &mut o2, now, &mut st) == Some(n) && u16::from_be_bytes([o2[34], o2[35]]) == ext;
    let evict = more && !from(peer(1), ext, &mut st) && from(peer(REMOTES as u8 + 1), ext, &mut st) && from(peer(2), ext, &mut st);
    // leave nothing behind
    for x in [ext, ext2] {
        if let Some(i) = slot_of_port(x) {
            release(unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }, i);
        }
    }
    let pass = one_map && all_in && stranger && no_inherit && evict;
    crate::_print(format_args!(
        " [P-nat-peers] {} — audit F6, remote peers per NAT mapping (address-dependent filtering kept): one socket to {} peers is one mapping={} inbound admitted from each of them={} | refused: a host never sent to={} another mapping's peer (and this one's peer on the other mapping)={} | one peer more: the oldest is forgotten, the newest and the others stay={} | entry {} B, table {} KiB\n",
        if pass { "PASS" } else { "FAIL" }, REMOTES, one_map, all_in, stranger, no_inherit, evict, core::mem::size_of::<Entry>(), core::mem::size_of::<Entry>() * N / 1024));
    pass
}

/// `flush_wan` on the live table (for [P-cfgd-wan]): mappings on two WAN addresses, the old one flushed — only its
/// entries are gone and the index still resolves every other mapping to its own slot. Leaves no test entries.
#[cfg(not(feature = "cm5"))]
pub fn flush_wan_selftest() -> bool {
    let (a, b) = ([192, 0, 2, 77], [198, 51, 100, 77]);
    let mut st = NatStats::default();
    let key = |k: usize| ([10u8, 99, 0xfe, k as u8], 61000 + k as u16);
    let mut idx = [0usize; 8];
    for k in 0..8 {
        let (ip, port) = key(k);
        idx[k] = lookup_or_alloc(17, 0, &[0; 6], &ip, port, 1, &mut st);
        unsafe { (*core::ptr::addr_of_mut!(TABLE))[idx[k]].wan = if k % 2 == 0 { a } else { b } };
    }
    let removed = flush_wan(a) == 4 && flush_wan([0; 4]) == 0;
    let t = unsafe { &*core::ptr::addr_of!(TABLE) };
    let only = (0..8).all(|k| {
        let (ip, port) = key(k);
        let f = index_find(t, 17, &ip, port);
        if k % 2 == 0 { f.is_none() && !t[idx[k]].used } else { f == Some(idx[k]) }
    });
    let rest = flush_wan(b) == 4;
    removed && only && rest
}

/// `[P-nat-csum]` (ADR 0067 E4) — the incremental checksum fix-up equals the full recompute. Frames
/// with valid checksums go through the SNAT rewrite and back; each result is compared byte for byte
/// with the same frame after `fix_csums` (the full recompute, the oracle).
fn csum_selftest() -> bool {
    // (protocol, IPv4 total length, TCP SYN carrying an MSS option, UDP sent without a checksum)
    const CASES: [(u8, usize, bool, bool); 7] =
        [(6, 1500, false, false), (6, 44, true, false), (6, 41, false, false), (17, 1500, false, false), (17, 61, false, false), (17, 60, false, true), (1, 84, false, false)];
    #[allow(clippy::too_many_arguments)]
    fn build(f: &mut [u8; 1514], proto: u8, tot: usize, syn: bool, udp0: bool, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, reply: bool) {
        f.fill(0);
        f[12] = 0x08;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&(tot as u16).to_be_bytes());
        f[22] = 64;
        f[23] = proto;
        f[26..30].copy_from_slice(&src);
        f[30..34].copy_from_slice(&dst);
        for (i, b) in f.iter_mut().enumerate().take(14 + tot).skip(34) {
            *b = (i * 7 + 3) as u8;
        }
        match proto {
            6 => {
                f[34..36].copy_from_slice(&sport.to_be_bytes());
                f[36..38].copy_from_slice(&dport.to_be_bytes());
                f[46] = if syn { 0x60 } else { 0x50 };
                f[47] = if syn && reply { 0x12 } else if syn { 0x02 } else { 0x10 };
                f[50] = 0;
                f[51] = 0;
                if syn {
                    f[54..58].copy_from_slice(&[2, 4, 0x23, 0x28]); // MSS 9000: always above the clamp
                }
            }
            17 => {
                f[34..36].copy_from_slice(&sport.to_be_bytes());
                f[36..38].copy_from_slice(&dport.to_be_bytes());
                f[38..40].copy_from_slice(&((tot - 20) as u16).to_be_bytes());
                f[40] = 0;
                f[41] = if udp0 { 0 } else { 1 }; // non-zero: `fix_csums` then computes it
            }
            _ => {
                f[34] = if reply { 0 } else { 8 };
                f[35] = 0;
                f[36] = 0;
                f[37] = 0;
                f[38..40].copy_from_slice(&(if reply { dport } else { sport }).to_be_bytes());
            }
        }
        fix_csums(&mut f[..], 20, 14 + tot);
    }
    let (wan, remote, client) = ([192u8, 0, 2, 1], [93u8, 184, 216, 34], [10u8, 66, 0, 5]);
    let (mut f, mut out, mut want) = ([0u8; 1514], [0u8; 1514], [0u8; 1514]);
    let mut st = NatStats::default();
    let (mut out_ok, mut in_ok, mut big) = (true, true, 0u32);
    for (k, &(proto, tot, syn, udp0)) in CASES.iter().enumerate() {
        let sport = 50_000 + k as u16;
        build(&mut f, proto, tot, syn, udp0, client, remote, sport, 443, false);
        let n = match outbound(&f[..14 + tot], IF_ETH1, &[10, 66, 0], &wan, &[2; 6], &[4; 6], &mut out, 200_000, &mut st) {
            Some(n) => n,
            None => {
                out_ok = false;
                continue;
            }
        };
        if k == 0 {
            big = unsafe { CSUM_BYTES };
        }
        want[..n].copy_from_slice(&out[..n]);
        fix_csums(&mut want[..], 20, n);
        out_ok &= out[..n] == want[..n] && (!udp0 || (out[40] == 0 && out[41] == 0));
        // the reply, addressed to the external port the mapping got
        let ext = if proto == 1 { u16::from_be_bytes([out[38], out[39]]) } else { u16::from_be_bytes([out[34], out[35]]) };
        build(&mut f, proto, tot, syn, udp0, remote, wan, 443, ext, true);
        match inbound(&f[..14 + tot], &wan, &[0; 6], [&[6; 6], &[8; 6]], &mut out, 200_001, &mut st) {
            Some((n, _)) => {
                want[..n].copy_from_slice(&out[..n]);
                fix_csums(&mut want[..], 20, n);
                in_ok &= out[..n] == want[..n] && out[30..34] == client;
            }
            None => in_ok = false,
        }
    }
    let clamped = st.mss_clamped == 2; // the SYN out and the SYN-ACK back: the option path was exercised
    // a checksum that was wrong on arrival is not repaired
    build(&mut f, 6, 1500, false, false, client, remote, 50_100, 443, false);
    f[50] ^= 0x01;
    let kept_wrong = match outbound(&f[..1514], IF_ETH1, &[10, 66, 0], &wan, &[2; 6], &[4; 6], &mut out, 200_002, &mut st) {
        Some(n) => {
            want[..n].copy_from_slice(&out[..n]);
            fix_csums(&mut want[..], 20, n);
            out[..n] != want[..n] && out[14..50] == want[14..50]
        }
        None => false,
    };
    crate::perfctr::emit("nat_rewrite_csum_bytes", big as u64);
    let pass = out_ok && in_ok && clamped && kept_wrong && big <= 22;
    crate::_print(format_args!(
        " [P-nat-csum] {} — ADR 0067 E4: the NAT rewrite updates checksums incrementally (RFC 1624) over the words it changed, not the whole datagram: outbound equals the full recompute over TCP / TCP SYN with a clamped MSS / odd length / UDP / UDP without a checksum (stays zero) / ICMP echo={} the replies inbound equal it too={} the MSS option path ran both ways={} a checksum wrong on arrival is not repaired={} bytes summed for a 1,500-byte TCP segment={} (was 1500)\n",
        if pass { "PASS" } else { "FAIL" }, out_ok, in_ok, clamped, kept_wrong, big));
    pass
}

/// One translated flow, read-only (Observe → flows). `dst` is the first destination the mapping
/// sent to (a mapping is endpoint-independent: it may have reached more); times are cntpct.
#[derive(Clone, Copy, Debug)]
pub struct FlowView {
    pub slot: u16,
    pub proto: u8,
    pub src: [u8; 4],
    pub sport: u16,
    pub dst: [u8; 4],
    pub dport: u16,
    pub first: u64,
    pub last: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    /// `TCP_*` bits seen on the mapping (0 for UDP / ICMP).
    pub tcp: u8,
}

/// Every live (not expired at `now`) mapping, in table order.
pub fn for_each_flow(now: u64, f: &mut dyn FnMut(&FlowView)) {
    let t = unsafe { &*core::ptr::addr_of!(TABLE) };
    for (i, e) in t.iter().enumerate() {
        if !e.used || now.wrapping_sub(e.last) > timeout(e.proto) {
            continue;
        }
        let dst = if e.dnat_to != [0; 4] { e.dnat_to } else { e.remotes[0] };
        f(&FlowView { slot: i as u16, proto: e.proto, src: e.in_ip, sport: e.in_port, dst, dport: e.dport,
            first: e.first, last: e.last, bytes_out: e.bytes_out, bytes_in: e.bytes_in, tcp: e.tcp });
    }
}

/// `[P-nat-index]`: the hashed forward index stays exact through a full table, evictions and slot reuse:
/// every live mapping resolves to its own entry, and a reused slot never answers for its old key.
pub fn index_selftest() -> bool {
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TABLE) };
    // runs at boot before any NAT traffic (the table is empty before and after; no 400 KB stack copy)
    reset_all();
    let mut st = NatStats::default();
    unsafe { SCAN_MAX = 0 };
    let key = |k: usize| ([10u8, 99, (k >> 8) as u8, k as u8], 1024 + (k % 7000) as u16);
    let mac = |k: usize| [2u8, 0, 0, 0, (k >> 8) as u8, k as u8]; // each address its own station
    // 1. fill the table: N distinct flows, each gets its own slot, each lookup returns it
    let mut fill = true;
    for k in 0..N {
        let (ip, port) = key(k);
        let i = lookup_or_alloc(6, 0, &mac(k), &ip, port, 1000 + k as u64, &mut st);
        fill &= i == k;
    }
    let mut hits = true;
    for k in 0..N {
        let (ip, port) = key(k);
        hits &= lookup_or_alloc(6, 0, &mac(k), &ip, port, 1000 + k as u64, &mut st) == k;
    }
    // 2. 512 new flows on a full table evict the least recently used; the evicted keys are gone,
    //    every other live key still resolves to its own slot
    for k in N..N + 512 {
        let (ip, port) = key(k);
        let _ = lookup_or_alloc(6, 0, &mac(k), &ip, port, 100_000 + k as u64, &mut st);
    }
    let mut consistent = st.table_evict == 512;
    for i in 0..N {
        let e = t[i];
        consistent &= e.used && index_find(t, e.proto, &e.in_ip, e.in_port) == Some(i);
    }
    let gone = (0..512).all(|k| {
        let (ip, port) = key(k);
        index_find(t, 6, &ip, port).is_none()
    });
    // 3. ADR 0067 E3: no new flow examined more than SWEEP entries (it was the whole table), and a slot
    //    `flush_wan` released is the next one handed out, with no sweep
    let scan_max = unsafe { SCAN_MAX };
    let bounded = scan_max as usize <= SWEEP;
    t[7].wan = [203, 0, 113, 7];
    let evicts = st.table_evict;
    let reuse = flush_wan([203, 0, 113, 7]) == 1
        && lookup_or_alloc(6, 0, &[0; 6], &[10, 98, 0, 1], 4242, 200_000, &mut st) == 7
        && st.table_evict == evicts;
    crate::perfctr::emit("nat_newflow_scan_max", scan_max as u64);
    let csum = csum_selftest();
    // 4. one client, 4,096 mappings whose ports it chose so that a PUBLIC mixer (key 0) puts them all into the first
    //    512 buckets: one run of thousands. The same keys under a secret key spread like any others.
    let (real_key, real_keyed) = unsafe { (HKEY, KEYED) };
    let run_of = |key: [u64; 2]| -> usize {
        reset_all();
        unsafe {
            HKEY = [0; 2];
            KEYED = true; // no TRNG draw inside this row
        }
        let ip = [10u8, 99, 0, 77];
        let mut picked = [(0u8, 0u16); N];
        let mut n = 0;
        'pick: for proto in [6u8, 17] {
            for port in 0..=u16::MAX {
                if hkey(proto, &ip, port) < 512 {
                    picked[n] = (proto, port);
                    n += 1;
                    if n == N {
                        break 'pick;
                    }
                }
            }
        }
        unsafe { HKEY = key };
        let mut st = NatStats::default();
        for (k, &(proto, port)) in picked[..n].iter().enumerate() {
            let _ = lookup_or_alloc(proto, 0, &[0; 6], &ip, port, 1000 + k as u64, &mut st);
        }
        let h = unsafe { &*core::ptr::addr_of!(HIDX) };
        let (mut best, mut cur) = (0usize, 0usize);
        for j in 0..2 * HN {
            if h[j & (HN - 1)] != 0 {
                cur += 1;
                best = best.max(cur.min(HN));
            } else {
                cur = 0;
            }
        }
        if n == N { best } else { usize::MAX }
    };
    let run_public = run_of([0; 2]);
    let run_keyed = run_of([0x6b8b_4567_327b_23c6, 0x643c_9869_6633_4873]);
    let keyed_spread = run_public >= 2048 && run_public != usize::MAX && run_keyed < 96;
    // 5. a full table. One client opens three tables' worth of flows: another's idle mappings stay. Then ten clients
    //    keep opening flows: the connections an eleventh one is using stay, however many it holds.
    let t0 = ticks_secs(1000);
    let mut st = NatStats::default();
    reset_all();
    let new = |ip: u8, port: usize, at: u64, st: &mut NatStats| lookup_or_alloc(6, 0, &[2, 0, 0, 0, 0, ip], &[10, 99, 0, ip], port as u16, at, st);
    for k in 0..10 {
        let i = new(3, 2000 + k, t0, &mut st);
        t[i].bytes_in = 1;
    }
    for k in 0..3 * N {
        let i = new(4, 1 + k, t0 + 1 + k as u64, &mut st);
        t[i].bytes_in = 1;
    }
    let flood_kept = (0..10).filter(|&k| index_find(t, 6, &[10, 99, 0, 3], 2000 + k).is_some()).count();
    // ... and the same flood from one station that sends from 50 addresses
    reset_all();
    for k in 0..10 {
        let i = new(3, 2000 + k, t0, &mut st);
        t[i].bytes_in = 1;
    }
    for k in 0..3 * N {
        let i = lookup_or_alloc(6, 0, &[2, 0, 0, 0, 0, 4], &[10, 99, 0, 100 + (k % 50) as u8], 1 + k as u16, t0 + 1 + k as u64, &mut st);
        t[i].bytes_in = 1;
    }
    let many_kept = (0..10).filter(|&k| index_find(t, 6, &[10, 99, 0, 3], 2000 + k).is_some()).count();
    reset_all();
    let mut in_use = [(0usize, 0u16); 400];
    for k in 0..N {
        let mine = k % 10 == 0 && k / 10 < in_use.len();
        let i = new(if mine { 5 } else { 20 + (k % 10) as u8 }, 1 + k, t0, &mut st);
        t[i].bytes_in = 1;
        if mine {
            in_use[k / 10] = (i, unsafe { XPORT[i] });
        }
    }
    for r in 1..=64usize {
        let at = t0 + ticks_secs(r as u64);
        for k in 0..in_use.len() {
            new(5, 1 + 10 * k, at, &mut st);
        }
        for k in 0..64 {
            let i = new(20 + (k % 10) as u8, 10_000 + 64 * r + k, at + 1, &mut st);
            t[i].bytes_in = 1;
        }
    }
    let use_kept = (0..in_use.len()).filter(|&k| in_use[k].1 != 0 && index_find(t, 6, &[10, 99, 0, 5], 1 + 10 * k as u16) == Some(in_use[k].0) && unsafe { XPORT[in_use[k].0] } == in_use[k].1).count();
    // a download: its last outbound packet is older than REST_S, inbound ones keep coming. Never at rest.
    reset_all();
    let dl = new(6, 7000, t0, &mut st);
    let port = unsafe { XPORT[dl] };
    let (peer, other) = ([203, 0, 113, 5], [203, 0, 113, 66]);
    note_remote(dl, &peer);
    for k in 0..N - 1 {
        let i = new(20 + (k % 10) as u8, 1 + k, t0 + 1, &mut st);
        t[i].bytes_in = 1;
    }
    let mut dl_kept = true;
    for r in 1..=64usize {
        let at = t0 + ticks_secs(r as u64);
        dl_kept &= entry_for_ext(6, port, &peer, at).is_some_and(|e| e.in_ip == [10, 99, 0, 6] && e.in_port == 7000);
        // a sender it never wrote to is no use of it
        dl_kept &= entry_for_ext(6, port, &other, at + 7).is_none() && t[dl].last == at;
        t[dl].bytes_in += 1;
        for k in 0..64 {
            let i = new(20 + (k % 10) as u8, 10_000 + 64 * r + k, at + 1, &mut st);
            t[i].bytes_in = 1;
        }
    }
    // ... and the bound of item 3 held on both ways through `victim`
    let bounded = bounded && unsafe { SCAN_MAX } as usize <= SWEEP;
    let fair = flood_kept == 10 && many_kept == 10 && use_kept == in_use.len() && dl_kept;
    reset_all();
    unsafe {
        HKEY = real_key;
        KEYED = real_keyed;
    }
    let pass = fill && hits && consistent && gone && bounded && reuse && csum && keyed_spread && fair;
    crate::_print(format_args!(
        " [P-nat-index] {} — NAT table {} mappings with a hashed forward index (was 256 with a linear scan per packet): full table each flow in its own slot={} every lookup O(1) to its entry={} 512 evictions keep the index exact={} evicted keys no longer resolve={}\n",
        if pass { "PASS" } else { "FAIL" }, N, fill, hits, consistent, gone));
    crate::_print(format_args!(
        "   new-flow allocation (ADR 0067 E3): entries examined per new flow max={} bounded to {}={} a released slot is reused with no eviction={}\n",
        scan_max, SWEEP, bounded, reuse));
    crate::_print(format_args!(
        "   index key: 4096 mappings of one client with ports chosen against a public mixer: longest run {} with key 0, {} under a secret key (< 96)={} | this boot's key from the TRNG={}\n",
        run_public, run_keyed, keyed_spread, real_keyed));
    crate::_print(format_args!(
        "   full table: another client's idle mappings left after a flood of {} flows: {} of 10, from one station with 50 addresses: {} of 10 | connections in use left while ten clients open 4096 more: {} of {}, and one that only receives={} | entries examined at most {}\n",
        3 * N, flood_kept, many_kept, use_kept, in_use.len(), dl_kept, unsafe { SCAN_MAX }));
    pass
}
