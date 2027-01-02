// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The evidence graph server (ADR 0089 D4): the wire format and the command handler around `graphtab`.
//!
//! This is everything the server does, as safe code that runs on the host. `os/neuro/el0-graph` is the shell
//! that puts it in an EL0 excursion server: one shared IO region, one command an excursion.
//!
//! **PROPOSED, version 0.** The format becomes an ABI when HomePods takes it into `hal` (as `neuroabi` was).
//! Until then both sides can use the constants and the encoders and decoders here.
//!
//! The server observes and remembers. Nothing here carries an enforcement decision (ADR 0023, C9), and
//! nothing in the reflex or in the supervisor depends on it (ADR 0089 D4). It sees **ids**, 64-bit numbers
//! the kernel chooses for an address or a name, never the address or the name itself. Turning an id back
//! into something an operator reads is the kernel's record (KN-6).
//!
//! Commands (IN and OUT are byte strings, little-endian):
//! - `CMD_EVENTS`  IN = n x 24-byte events. OUT = nothing. A bad record is skipped and counted, the good
//!   ones are applied, and the status is `ST_BAD_INPUT`.
//! - `CMD_EVENTS_INFERRED`  As `CMD_EVENTS`, for a writer that holds only the `Inferred` capability (ADR 0089
//!   D2 rule 1, D10's last gate). Only `EV_NAME_JOINED` is applied. Any other kind, well-formed or not, is
//!   refused: nothing is stored, it is counted in `Stats::events_refused`, and the status is `ST_BAD_INPUT`.
//!   The kernel decides which command a writer's channel reaches; the record cannot choose.
//! - `CMD_SWEEP`   IN = `[now u32]`. Removes what was not seen for the window (7 days).
//! - `CMD_WALK`    IN = `[dev u8][0; 3][skip u32]`. OUT = `[total u32][next u32]` then 32-byte records:
//!   the two-hop walk from the device (`GraphTab::walk`), from record `skip` on, as many as fit. `next` is
//!   the `skip` of the following call; the walk is complete when `next == total`. Pages are only consistent
//!   with each other if no event or sweep runs between them.
//! - `CMD_LABELS_LOAD` IN = n x 16-byte records, each the first 16 bytes of a `CMD_LABELS` record. Puts the
//!   learning record back after a restart. **Accepted only before the first `CMD_LABEL` or `CMD_OUTCOME`
//!   since the server started or was reset**; after that it is refused whole, so it cannot be used to
//!   rewrite what the owner said in this run. Each record passes the same closed lists as when it was
//!   written; a bad one is skipped and counted, and the status is `ST_BAD_INPUT`. What is loaded is only as
//!   trustworthy as the place the kernel kept it: the kernel must load only what it read from this server
//!   and stored where nothing else can write.
//! - `CMD_EXPLAIN` IN = `[dev u8][0; 3][skip u32][addr u64]`. OUT = `[total u32][next u32][others u32]` then
//!   32-byte records as `CMD_WALK`: what the table holds about one device and one address
//!   (`GraphTab::explain`), for the incident view. `others`: how many other devices hold a connection to
//!   the address. It reads; it decides nothing.
//! - `CMD_USERS`   IN = `[what u8][0; 7][id u64]`, `what` 0: an address, 1: a name. OUT = 12-byte records `[dev u8][how u8]
//!   [first_h u16][last u32][count u32]`, one for each device that connected to the address or asked for the name (`GraphTab::users`,
//!   `User`), in the order of their numbers. At most 256, so there is never a second page. Nothing: the table does not know the place, or nobody
//!   used it. **Two devices of one service often have two addresses,** so ask for its name too.
//! - `CMD_ACCESS_EVENTS` IN = n x 24-byte records `[session u64][target u64][ts u32][kind u8][target kind u8]
//!   [act u8][result u8]`: who signed in, from where, and what they did (ADR 0089 A5, `accesstab`). OUT =
//!   nothing. A bad record is refused and counted, the good ones are applied. **Only the kernel sends it.** After
//!   a restart or a reset the kernel sends the sign-ins of the sessions that still live, with their own times.
//! - `CMD_ACCESS`  IN = `[question u8][target kind u8][0; 2][skip u32][id u64]` (`accesstab::Q_*`). OUT = `[total u32]
//!   [next u32][bad u32][unknown u32][sessions out u32][refused out u32][over u32][0 u32]` then 32-byte records
//!   `[session u64][target u64][first u32][last u32][count u16][kind][target kind][act][result][class][0]`.
//! - `CMD_DEVICE`  IN = `[dev u8]`. OUT = `[edges u16][addrs u16][names u16][0 u16][refused u32]`.
//! - `CMD_STATS`   OUT = 112 bytes (`Stats`).
//! - `CMD_INFO`    OUT = 40 bytes (`Info`).
//! - `CMD_RESET`   Forgets everything, the learning record included.
//! - `CMD_FORGET`  IN = `[dev u8]`. Forgets one device: what it did, and the addresses and names that only it used (`GraphTab::forget`). For
//!   the owner's "erase this device". It does not touch who signed in and did what (`accesstab`), nor the learning record, which names
//!   detections. The text of a name that has gone is the kernel's to drop.
//! - `CMD_LABEL`   IN = `[target kind u8][verdict u8][reason u8][0 u8][ts u32][target u64]`. The owner's
//!   judgement (ADR 0089 D6, `labeltab`). **Only the owner's capability may reach this command**: the kernel
//!   sends it from the owner's authenticated route and from nowhere else. Stored as `Declared`. Values not
//!   on the closed lists, or a non-zero pad byte, are refused and counted.
//! - `CMD_OUTCOME` IN = `[what u8][0; 3][ts u32][target u64]`. What became of an action on a detection
//!   (`W_HELD`, `W_RETURNED`: `Observed`; `W_RESTORED`: `Verified`). Written by the kernel. It cannot write
//!   a label.
//! - `CMD_LABELS`  IN = `[skip u32]`. OUT = `[total u32][next u32][replaced u32][evicted u32][refused u32]
//!   [0 u32]` then 24-byte records `[target u64][ts u32][target kind u8][what u8][verdict u8][reason u8]
//!   [class u8][0; 7]`, from record `skip` on, as many as fit.
//!
//! Order: send a device's connection before the name it used. A name event whose address no device
//! has connected to stores nothing and is counted in `Stats::answers_unused`.
//!
//! Charging: an `answered` edge belongs to no device's edge quota and is not in `CMD_DEVICE`'s `edges`.
//! The name node it creates, if it creates one, is charged to `dev` and is in that device's `names`.
//!
//! Class (ADR 0089 D2): the record has no class field, so a record cannot claim a class. The server gives
//! the class from what the event says happened (rule 1):
//! - `EV_ASKED`, `EV_TCP`, `EV_UDP`, `EV_NAME_SAID`: a packet the data plane saw. `CLASS_OBSERVED`.
//! - `EV_NAME_JOINED`: a name attached to an address because the device was given that address in a DNS
//!   answer. The connection did not say the name. `CLASS_INFERRED`.
//! - Kind 2 (`EV_ANSWERED` of formats 0.1 to 0.4: the join, stamped Observed) is gone since 0.5 and is refused
//!   as a bad record. The number is not reused.
//!
//! A said name and a joined name for one (name, address) are two `answered` edges beside each other (rule
//! 2, no promotion in place). On the 20-day recording a joined name was the name the connection said in
//! 3,361 of 3,666 cases (`docs/research/knir-answered-confidence-results-2026-12-22.md`).
//! An edge has no stored confidence: 16 bytes are full.
//!
//! Time: `ts` and `now` are seconds on one clock the kernel chooses. The table does not order events; an
//! event older than one already stored counts, but never makes the edge older (until engine revision 2 it did).
//! So the graph can be refilled from stored events after a restart, also when live traffic came first
//! (`examples/graph_refill.rs`, ADR 0089 Amendment A6).
use crate::labeltab::{class_of, LabelTab, Rec};
use crate::accesstab::{Acc, AccessTab, K_DID, K_REFUSED_AT, K_SIGNED_IN, Q_TARGET};
use crate::graphtab::{EdgeView, GraphTab, Hop, Kind, Params, Proto, User, CLASS_INFERRED, CLASS_OBSERVED};

pub const ABI_MAJOR: u16 = 0;
pub const ABI_MINOR: u16 = 11; // 0.2: `answers_unused` at the end of STATS. 0.3: walk records carry the class (no byte moves). 0.4: `EV_NAME_SAID`, `EV_NAME_JOINED`. 0.5: kind 2 (`EV_ANSWERED`) is refused. 0.6: `CMD_EVENTS_INFERRED`; `events_refused` at the end of STATS. 0.7: `CMD_LABEL`, `CMD_OUTCOME`, `CMD_LABELS`. 0.8: `CMD_EXPLAIN`. 0.9: `CMD_LABELS_LOAD`. 0.10: `CMD_ACCESS_EVENTS`, `CMD_ACCESS`. 0.11: `CMD_USERS`, `CMD_FORGET`
/// Bump when `graphtab`'s rules change (the golden files pin them). 2: an older event no longer moves `last` back.
pub const ENGINE_REV: u32 = 2;

/// The IO header, as `hal::neuroabi`: `[magic u32][cmd u32][in_len u32][status u32][out_len u32][abi u32]`.
pub const MAGIC: u32 = u32::from_le_bytes(*b"HQGR");
pub const H_MAGIC: usize = 0;
pub const H_CMD: usize = 4;
pub const H_IN_LEN: usize = 8;
pub const H_STATUS: usize = 12;
pub const H_OUT_LEN: usize = 16;
/// The version the kernel speaks, `major << 16 | minor`.
pub const H_ABI: usize = 20;
pub const ABI_WORD: u32 = (ABI_MAJOR as u32) << 16 | ABI_MINOR as u32;

/// The server's window, PROPOSED (HomePods assigns the bases): image (code, and the table in `.bss`), then
/// the stack, then the IO region. 1,088 KiB, inside one 2 MiB block.
pub const IMAGE_MAX: usize = 0x10_0000;
pub const STACK_OFF: usize = IMAGE_MAX;
pub const STACK_SIZE: usize = 0x8000; // a walk keeps 8 KiB of marks on it
pub const IO_OFF: usize = STACK_OFF + STACK_SIZE;
pub const IO_SIZE: usize = 0x8000;
pub const WINDOW_END: usize = IO_OFF + IO_SIZE;
pub const IN_OFF: usize = 0x40;
pub const IN_MAX: usize = 0x3000; // 512 events an excursion
pub const OUT_OFF: usize = IN_OFF + IN_MAX;
pub const OUT_MAX: usize = IO_SIZE - OUT_OFF; // 20,416 bytes: 637 walk records a page
const _: () = assert!(IN_MAX.is_multiple_of(EV_SIZE) && OUT_MAX >= WALK_HDR + WALK_REC && WINDOW_END <= 0x20_0000);

pub const CMD_EVENTS: u32 = 1;
pub const CMD_SWEEP: u32 = 2;
pub const CMD_WALK: u32 = 3;
pub const CMD_DEVICE: u32 = 4;
pub const CMD_STATS: u32 = 5;
pub const CMD_INFO: u32 = 6;
pub const CMD_RESET: u32 = 7;
pub const CMD_EVENTS_INFERRED: u32 = 8;
pub const CMD_LABEL: u32 = 9;
pub const CMD_OUTCOME: u32 = 10;
pub const CMD_LABELS: u32 = 11;
pub const CMD_EXPLAIN: u32 = 12;
pub const CMD_LABELS_LOAD: u32 = 13;
pub const CMD_ACCESS_EVENTS: u32 = 14;
pub const CMD_ACCESS: u32 = 15;
pub const CMD_USERS: u32 = 16;
pub const CMD_FORGET: u32 = 17;
/// Test only, handled by the shell: the server panics, so the kernel can show fault containment.
pub const CMD_SELFTEST_FAULT: u32 = 99;

pub const ST_OK: u32 = 0;
pub const ST_BAD_CMD: u32 = 2;
pub const ST_BAD_INPUT: u32 = 3;
/// The kernel speaks a major version this server does not.
pub const ST_BAD_VERSION: u32 = 4;
pub const ST_PANIC: u32 = 6;

/// Event, 24 bytes: `[kind u8][dev u8][port u16][ts u32][a u64][b u64]`.
/// - `EV_ASKED`: device `dev` asked for name `a`. `b` and `port` are 0.
/// - `EV_TCP`, `EV_UDP`: device `dev` connected to address `a` on `port`. `b` is 0.
/// - `EV_NAME_SAID`: device `dev`'s connection to address `b` said name `a` itself (the server name of a TLS
///   ClientHello or of a QUIC Initial, an HTTP Host). `port` is 0. Writes an `answered` edge, Observed.
/// - `EV_NAME_JOINED`: name `a` was answered with address `b` and device `dev` then connected to `b` (ADR
///   0089 A2.2: a name from the answer memory). `port` is 0. Writes an `answered` edge, Inferred. Send it only
///   for a connection that said no name.
pub const EV_SIZE: usize = 24;
pub const EV_ASKED: u8 = 1;
// 2 was `EV_ANSWERED` (formats 0.1 to 0.4). Not reused.
pub const EV_TCP: u8 = 3;
pub const EV_UDP: u8 = 4;
pub const EV_NAME_SAID: u8 = 5;
pub const EV_NAME_JOINED: u8 = 6;

/// Walk record, 32 bytes:
/// `[hop u8][kind u8][class u8][0 u8][port u16][count u16][last u32][first_h u16][0 u16][from u64][to u64]`.
/// `hop`: `HOP_OWN`, `HOP_NAMED` or `HOP_NAMED_ASKED`. `kind` is `graphtab::Kind` as a number.
pub const WALK_HDR: usize = 8;
pub const WALK_REC: usize = 32;
pub const HOP_OWN: u8 = 0;
pub const HOP_NAMED: u8 = 1;
pub const HOP_NAMED_ASKED: u8 = 2;

pub const EXPLAIN_IN: usize = 16;
pub const EXPLAIN_HDR: usize = 12;
pub const USERS_IN: usize = 16;
pub const USER_REC: usize = 12;
const _: () = assert!(OUT_MAX >= crate::graphtab::DEVS * USER_REC);
pub const LABEL_IN: usize = 16;
pub const LABELS_HDR: usize = 24;
pub const LABEL_REC: usize = 24;
pub const ACCESS_EV: usize = 24;
pub const ACCESS_IN: usize = 16;
pub const ACCESS_HDR: usize = 32;
pub const ACCESS_REC: usize = 32;
pub const DEVICE_LEN: usize = 12;
pub const STATS_LEN: usize = 112;
pub const INFO_LEN: usize = 40;

pub(crate) fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
pub(crate) fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
pub(crate) fn le64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_le_bytes(a)
}

/// Encode one event (the kernel side). `None`: a kind outside the format, or a field that must be 0 is not.
pub fn encode_event(kind: u8, dev: u8, port: u16, ts: u32, a: u64, b: u64) -> Option<[u8; EV_SIZE]> {
    let ok = match kind {
        EV_ASKED => b == 0 && port == 0,
        EV_NAME_SAID | EV_NAME_JOINED => port == 0,
        EV_TCP | EV_UDP => b == 0,
        _ => false,
    };
    if !ok {
        return None;
    }
    let mut r = [0u8; EV_SIZE];
    r[0] = kind;
    r[1] = dev;
    r[2..4].copy_from_slice(&port.to_le_bytes());
    r[4..8].copy_from_slice(&ts.to_le_bytes());
    r[8..16].copy_from_slice(&a.to_le_bytes());
    r[16..24].copy_from_slice(&b.to_le_bytes());
    Some(r)
}

/// One walk record, checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkRec {
    pub hop: Hop,
    pub edge: EdgeView,
}

/// Decode one walk record for a walk from `dev` (the kernel side: what the server returns is untrusted).
/// `None`: a field outside the format, or a record that cannot belong to that walk.
pub fn decode_walk(r: &[u8], dev: u8) -> Option<WalkRec> {
    if r.len() != WALK_REC || r[2] > CLASS_INFERRED || r[3] != 0 || le16(&r[14..]) != 0 {
        return None;
    }
    let kind = match r[1] {
        0 => Kind::Asked,
        1 => Kind::Answered,
        2 => Kind::Tcp,
        3 => Kind::Udp,
        4 => Kind::ManyTcp,
        5 => Kind::ManyUdp,
        _ => return None,
    };
    let hop = match r[0] {
        HOP_OWN => Hop::Own,
        HOP_NAMED => Hop::Named { asked: false },
        HOP_NAMED_ASKED => Hop::Named { asked: true },
        _ => return None,
    };
    let edge = EdgeView {
        kind,
        from: le64(&r[16..]),
        to: le64(&r[24..]),
        port: le16(&r[4..]),
        last: le32(&r[8..]),
        count: le16(&r[6..]),
        first_h: le16(&r[12..]),
        class: r[2],
    };
    let fits = match hop {
        Hop::Own => kind != Kind::Answered && edge.from == dev as u64,
        Hop::Named { .. } => kind == Kind::Answered,
    };
    let port_ok = matches!(kind, Kind::Tcp | Kind::Udp) || edge.port == 0;
    (fits && port_ok && edge.count > 0).then_some(WalkRec { hop, edge })
}

/// Decode one record of `CMD_USERS` (the kernel side). `is_name`: what was asked. `None`: a record that cannot be an answer to it.
pub fn decode_user(r: &[u8], is_name: bool) -> Option<User> {
    if r.len() != USER_REC {
        return None;
    }
    let u = User { dev: r[0], how: r[1], first_h: le16(&r[2..]), last: le32(&r[4..]), count: le32(&r[8..]) };
    let how = if is_name { u.how == User::ASKED } else { matches!(u.how, User::TCP | User::UDP) || u.how == User::TCP | User::UDP };
    (how && u.count > 0).then_some(u)
}

/// What `CMD_STATS` returns.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub edges: u32,
    pub addrs: u32,
    pub names: u32,
    pub devices: u32,
    /// `graphtab::Counters`, in its order: evictions, premature, folded_ports, quota_replacements,
    /// edge_quota_drop, node_quota_drop, cap_drop, bucket_drop.
    pub counters: [u64; 8],
    pub events_ok: u32,
    pub events_bad: u32,
    pub batches_bad: u32,
    pub sweeps: u32,
    /// The largest `ts` or `now` seen.
    pub last_ts: u32,
    pub resets: u32,
    /// Name events (`EV_NAME_SAID`, `EV_NAME_JOINED`) whose address no device had connected to: well-formed, counted in `events_ok`,
    /// and nothing was stored (ADR 0089 A2.2, written on use). A feed that sends answers before the
    /// connection shows up here.
    pub answers_unused: u32,
    /// Records sent with `CMD_EVENTS_INFERRED` that were not `EV_NAME_JOINED`: a writer with only the
    /// `Inferred` capability tried to write something else. Nothing was stored.
    pub events_refused: u32,
}

pub fn decode_stats(b: &[u8]) -> Option<Stats> {
    if b.len() != STATS_LEN {
        return None;
    }
    let mut s = Stats { edges: le32(b), addrs: le32(&b[4..]), names: le32(&b[8..]), devices: le32(&b[12..]), ..Stats::default() };
    for (i, c) in s.counters.iter_mut().enumerate() {
        *c = le64(&b[16 + 8 * i..]);
    }
    (s.events_ok, s.events_bad, s.batches_bad) = (le32(&b[80..]), le32(&b[84..]), le32(&b[88..]));
    (s.sweeps, s.last_ts, s.resets, s.answers_unused) = (le32(&b[92..]), le32(&b[96..]), le32(&b[100..]), le32(&b[104..]));
    s.events_refused = le32(&b[108..]);
    Some(s)
}

/// What `CMD_INFO` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub abi_major: u16,
    pub abi_minor: u16,
    pub engine_rev: u32,
    pub edge_slots: u32,
    pub node_slots: u32,
    pub table_bytes: u32,
    pub devices: u32,
    pub params: Params,
}

pub fn decode_info(b: &[u8]) -> Option<Info> {
    if b.len() != INFO_LEN || b[33] != 0 || le16(&b[38..]) != 0 {
        return None;
    }
    Some(Info {
        abi_major: le16(b),
        abi_minor: le16(&b[2..]),
        engine_rev: le32(&b[4..]),
        edge_slots: le32(&b[8..]),
        node_slots: le32(&b[12..]),
        table_bytes: le32(&b[16..]),
        devices: le32(&b[20..]),
        params: Params {
            edge_quota: le16(&b[24..]),
            addr_quota: le16(&b[26..]),
            name_quota: le16(&b[28..]),
            name_cap: le16(&b[30..]),
            port_cap: b[32],
            window_s: le32(&b[34..]),
        },
    })
}

/// The server's state. All-zero bytes are a server that has not started: it can live in `.bss`.
pub struct Server<const E: usize, const N: usize> {
    pub tab: GraphTab<E, N>,
    /// The learning record (ADR 0089 D6). All-zero bytes are an empty one.
    pub labels: LabelTab,
    /// Who signed in, from where, and what they did (ADR 0089 A5). All-zero bytes are an empty one.
    pub access: AccessTab,
    ready: bool,
    /// A label or an outcome was written since the start or the last reset: loading is over.
    labels_live: bool,
    events_ok: u32,
    events_bad: u32,
    batches_bad: u32,
    sweeps: u32,
    last_ts: u32,
    resets: u32,
    answers_unused: u32,
    events_refused: u32,
}

/// `CMD_ACCESS_EVENTS`, also of the graph of a server (`srvgraph`).
pub(crate) fn access_events(t: &mut AccessTab, inb: &[u8]) -> u32 {
    let (recs, rest) = inb.as_chunks::<ACCESS_EV>();
    let mut bad = !rest.is_empty();
    for r in recs {
        bad |= !t.event(Acc { session: le64(r), target: le64(&r[8..]), last: le32(&r[16..]), kind: r[20], okind: r[21], act: r[22], res: r[23], ..Acc::default() });
    }
    if bad { ST_BAD_INPUT } else { ST_OK }
}

/// The IN of `CMD_ACCESS` is well formed.
pub(crate) fn access_asked(inb: &[u8]) -> bool {
    inb.len() == ACCESS_IN && inb[0] <= Q_TARGET && inb[2..4] == [0; 2]
}

/// `CMD_ACCESS`, for an `inb` that `access_asked` accepts and an `out` of `ACCESS_HDR` bytes at least.
pub(crate) fn access_page(t: &AccessTab, inb: &[u8], out: &mut [u8]) -> usize {
    let (skip, room) = (le32(&inb[4..]), (out.len() - ACCESS_HDR) / ACCESS_REC);
    let (hdr, body) = out.split_at_mut(ACCESS_HDR);
    let (mut total, mut put) = (0u32, 0usize);
    t.each(inb[0], inb[1], le64(&inb[8..]), |r| {
        if total >= skip && put < room {
            let o = &mut body[put * ACCESS_REC..(put + 1) * ACCESS_REC];
            o[0..8].copy_from_slice(&r.session.to_le_bytes());
            o[8..16].copy_from_slice(&r.target.to_le_bytes());
            o[16..20].copy_from_slice(&r.first.to_le_bytes());
            o[20..24].copy_from_slice(&r.last.to_le_bytes());
            o[24..26].copy_from_slice(&r.count.to_le_bytes());
            o[26..32].copy_from_slice(&[r.kind, r.okind, r.act, r.res, crate::accesstab::class_of(r.kind), 0]);
            put += 1;
        }
        total += 1;
    });
    let c = t.c;
    for (i, v) in [total, skip.min(total) + put as u32, c.bad, c.unknown, c.sessions_out, c.refused_out, c.over, 0].iter().enumerate() {
        hdr[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    ACCESS_HDR + put * ACCESS_REC
}

impl<const E: usize, const N: usize> Server<E, N> {
    pub const fn zeroed() -> Self {
        Server { tab: GraphTab::zeroed(), labels: LabelTab::zeroed(), access: AccessTab::zeroed(), ready: false, labels_live: false, events_ok: 0, events_bad: 0, batches_bad: 0, sweeps: 0, last_ts: 0, resets: 0, answers_unused: 0, events_refused: 0 }
    }

    /// `inferred_only`: the writer holds only the `Inferred` capability (`CMD_EVENTS_INFERRED`).
    fn events(&mut self, inb: &[u8], inferred_only: bool) -> u32 {
        // The class is set here from the kind of event, not from a field of the record, and which kinds a
        // writer may send comes from the command the kernel gave it (ADR 0089 D2 rule 1).
        let (recs, rest) = inb.as_chunks::<EV_SIZE>();
        let mut bad = !rest.is_empty();
        for r in recs {
            let (kind, dev, port, ts) = (r[0], r[1], le16(&r[2..]), le32(&r[4..]));
            let (a, b) = (le64(&r[8..]), le64(&r[16..]));
            if inferred_only && kind != EV_NAME_JOINED {
                bad = true;
                self.events_refused = self.events_refused.wrapping_add(1);
                continue;
            }
            self.tab.set_write_class(if kind == EV_NAME_JOINED { CLASS_INFERRED } else { CLASS_OBSERVED });
            match kind {
                EV_ASKED if b == 0 && port == 0 => self.tab.asked(dev, a, ts),
                EV_NAME_SAID | EV_NAME_JOINED if port == 0 => {
                    if !self.tab.has_addr(b) {
                        self.answers_unused = self.answers_unused.wrapping_add(1);
                    }
                    self.tab.answered(a, b, dev, ts)
                }
                EV_TCP | EV_UDP if b == 0 => {
                    self.tab.connected(dev, a, if kind == EV_TCP { Proto::Tcp } else { Proto::Udp }, port, ts);
                }
                _ => {
                    bad = true;
                    self.events_bad = self.events_bad.wrapping_add(1);
                    continue;
                }
            }
            self.events_ok = self.events_ok.wrapping_add(1);
            self.last_ts = self.last_ts.max(ts);
        }
        if bad {
            self.batches_bad = self.batches_bad.wrapping_add(1);
            ST_BAD_INPUT
        } else {
            ST_OK
        }
    }

    fn put_rec(r: &mut [u8], hop: Hop, e: &EdgeView) {
        r[0] = match hop {
            Hop::Own => HOP_OWN,
            Hop::Named { asked: false } => HOP_NAMED,
            Hop::Named { asked: true } => HOP_NAMED_ASKED,
        };
        r[1] = e.kind as u8;
        r[2] = e.class;
        r[3] = 0;
        r[4..6].copy_from_slice(&e.port.to_le_bytes());
        r[6..8].copy_from_slice(&e.count.to_le_bytes());
        r[8..12].copy_from_slice(&e.last.to_le_bytes());
        r[12..14].copy_from_slice(&e.first_h.to_le_bytes());
        r[14..16].fill(0);
        r[16..24].copy_from_slice(&e.from.to_le_bytes());
        r[24..32].copy_from_slice(&e.to.to_le_bytes());
    }

    fn walk(&self, dev: u8, skip: u32, out: &mut [u8]) -> usize {
        let room = (out.len() - WALK_HDR) / WALK_REC;
        let (mut total, mut put) = (0u32, 0usize);
        let (hdr, body) = out.split_at_mut(WALK_HDR);
        self.tab.walk(dev, |hop, e| {
            if total >= skip && put < room {
                Self::put_rec(&mut body[put * WALK_REC..(put + 1) * WALK_REC], hop, &e);
                put += 1;
            }
            total += 1;
        });
        hdr[0..4].copy_from_slice(&total.to_le_bytes());
        hdr[4..8].copy_from_slice(&(skip.min(total) + put as u32).to_le_bytes());
        WALK_HDR + put * WALK_REC
    }

    fn explain(&self, dev: u8, skip: u32, addr: u64, out: &mut [u8]) -> usize {
        let room = (out.len() - EXPLAIN_HDR) / WALK_REC;
        let (mut total, mut put) = (0u32, 0usize);
        let (hdr, body) = out.split_at_mut(EXPLAIN_HDR);
        let others = self.tab.explain(dev, addr, |hop, e| {
            if total >= skip && put < room {
                Self::put_rec(&mut body[put * WALK_REC..(put + 1) * WALK_REC], hop, &e);
                put += 1;
            }
            total += 1;
        });
        hdr[0..4].copy_from_slice(&total.to_le_bytes());
        hdr[4..8].copy_from_slice(&(skip.min(total) + put as u32).to_le_bytes());
        hdr[8..12].copy_from_slice(&others.to_le_bytes());
        EXPLAIN_HDR + put * WALK_REC
    }

    /// `out` has room for every device.
    fn users(&self, is_name: bool, id: u64, out: &mut [u8]) -> usize {
        let mut n = 0;
        self.tab.users(is_name, id, |u| {
            let r = &mut out[n..n + USER_REC];
            (r[0], r[1]) = (u.dev, u.how);
            r[2..4].copy_from_slice(&u.first_h.to_le_bytes());
            r[4..8].copy_from_slice(&u.last.to_le_bytes());
            r[8..12].copy_from_slice(&u.count.to_le_bytes());
            n += USER_REC;
        });
        n
    }

    /// Run one command. Returns the status and how many bytes of `out` it wrote. It never panics on any
    /// input; an `out` too small for a fixed reply is `ST_BAD_INPUT`.
    pub fn run(&mut self, p: Params, cmd: u32, inb: &[u8], out: &mut [u8]) -> (u32, usize) {
        if !self.ready {
            self.tab.init(p);
            self.ready = true;
        }
        match cmd {
            CMD_EVENTS => (self.events(inb, false), 0),
            CMD_EVENTS_INFERRED => (self.events(inb, true), 0),
            CMD_SWEEP if inb.len() == 4 => {
                let now = le32(inb);
                self.tab.sweep(now);
                self.access.sweep(now, p.window_s);
                self.sweeps = self.sweeps.wrapping_add(1);
                self.last_ts = self.last_ts.max(now);
                (ST_OK, 0)
            }
            CMD_WALK if inb.len() == 8 && inb[1..4] == [0; 3] && out.len() >= WALK_HDR => {
                (ST_OK, self.walk(inb[0], le32(&inb[4..]), out))
            }
            CMD_EXPLAIN if inb.len() == EXPLAIN_IN && inb[1..4] == [0; 3] && out.len() >= EXPLAIN_HDR => {
                (ST_OK, self.explain(inb[0], le32(&inb[4..]), le64(&inb[8..]), out))
            }
            CMD_USERS if inb.len() == USERS_IN && inb[0] <= 1 && inb[1..8] == [0; 7] && out.len() >= crate::graphtab::DEVS * USER_REC => {
                (ST_OK, self.users(inb[0] == 1, le64(&inb[8..]), out))
            }
            CMD_FORGET if inb.len() == 1 => {
                self.tab.forget(inb[0]);
                (ST_OK, 0)
            }
            CMD_DEVICE if inb.len() == 1 && out.len() >= DEVICE_LEN => {
                let dev = inb[0];
                let (addrs, names) = self.tab.device_nodes(dev);
                let o = &mut out[..DEVICE_LEN];
                o[0..2].copy_from_slice(&self.tab.device_edges(dev).to_le_bytes());
                o[2..4].copy_from_slice(&addrs.to_le_bytes());
                o[4..6].copy_from_slice(&names.to_le_bytes());
                o[6..8].fill(0);
                o[8..12].copy_from_slice(&self.tab.device_refused(dev).to_le_bytes());
                (ST_OK, DEVICE_LEN)
            }
            CMD_STATS if inb.is_empty() && out.len() >= STATS_LEN => {
                let (t, c) = (&self.tab, &self.tab.c);
                let o = &mut out[..STATS_LEN];
                for (i, v) in [t.edge_count(), t.addr_count(), t.name_count(), t.device_count()].iter().enumerate() {
                    o[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
                }
                let cs = [c.evictions, c.premature, c.folded_ports, c.quota_replacements, c.edge_quota_drop, c.node_quota_drop, c.cap_drop, c.bucket_drop];
                for (i, v) in cs.iter().enumerate() {
                    o[16 + 8 * i..24 + 8 * i].copy_from_slice(&v.to_le_bytes());
                }
                let ws = [self.events_ok, self.events_bad, self.batches_bad, self.sweeps, self.last_ts, self.resets, self.answers_unused, self.events_refused];
                for (i, v) in ws.iter().enumerate() {
                    o[80 + 4 * i..84 + 4 * i].copy_from_slice(&v.to_le_bytes());
                }
                (ST_OK, STATS_LEN)
            }
            CMD_INFO if inb.is_empty() && out.len() >= INFO_LEN => {
                let o = &mut out[..INFO_LEN];
                o[0..2].copy_from_slice(&ABI_MAJOR.to_le_bytes());
                o[2..4].copy_from_slice(&ABI_MINOR.to_le_bytes());
                o[4..8].copy_from_slice(&ENGINE_REV.to_le_bytes());
                o[8..12].copy_from_slice(&(E as u32).to_le_bytes());
                o[12..16].copy_from_slice(&(N as u32).to_le_bytes());
                o[16..20].copy_from_slice(&(core::mem::size_of::<GraphTab<E, N>>() as u32).to_le_bytes());
                o[20..24].copy_from_slice(&(crate::graphtab::DEVS as u32).to_le_bytes());
                o[24..26].copy_from_slice(&p.edge_quota.to_le_bytes());
                o[26..28].copy_from_slice(&p.addr_quota.to_le_bytes());
                o[28..30].copy_from_slice(&p.name_quota.to_le_bytes());
                o[30..32].copy_from_slice(&p.name_cap.to_le_bytes());
                o[32] = p.port_cap;
                o[33] = 0;
                o[34..38].copy_from_slice(&p.window_s.to_le_bytes());
                o[38..40].fill(0);
                (ST_OK, INFO_LEN)
            }
            CMD_LABELS_LOAD if !self.labels_live && inb.len().is_multiple_of(LABEL_IN) => {
                let mut bad = false;
                for r in inb.as_chunks::<LABEL_IN>().0 {
                    let rec = Rec { target: le64(r), ts: le32(&r[8..]), tkind: r[12], what: r[13], verdict: r[14], reason: r[15] };
                    bad |= !self.labels.restore(rec);
                }
                (if bad { ST_BAD_INPUT } else { ST_OK }, 0)
            }
            CMD_LABELS_LOAD => {
                self.labels.refused = self.labels.refused.wrapping_add(1);
                (ST_BAD_INPUT, 0)
            }
            CMD_LABEL if inb.len() == LABEL_IN => {
                self.labels_live = true;
                let ok = inb[3] == 0 && self.labels.label(inb[0], le64(&inb[8..]), inb[1], inb[2], le32(&inb[4..]));
                if inb[3] != 0 {
                    self.labels.refused = self.labels.refused.wrapping_add(1);
                }
                (if ok { ST_OK } else { ST_BAD_INPUT }, 0)
            }
            CMD_OUTCOME if inb.len() == LABEL_IN => {
                self.labels_live = true;
                let ok = inb[1..4] == [0; 3] && self.labels.outcome(inb[0], le64(&inb[8..]), le32(&inb[4..]));
                if inb[1..4] != [0; 3] {
                    self.labels.refused = self.labels.refused.wrapping_add(1);
                }
                (if ok { ST_OK } else { ST_BAD_INPUT }, 0)
            }
            CMD_LABELS if inb.len() == 4 && out.len() >= LABELS_HDR => {
                let (skip, total) = (le32(inb) as usize, self.labels.len());
                let room = (out.len() - LABELS_HDR) / LABEL_REC;
                let mut n = 0;
                for r in self.labels.iter().skip(skip).take(room) {
                    let o = &mut out[LABELS_HDR + n * LABEL_REC..LABELS_HDR + (n + 1) * LABEL_REC];
                    o[0..8].copy_from_slice(&r.target.to_le_bytes());
                    o[8..12].copy_from_slice(&r.ts.to_le_bytes());
                    o[12..17].copy_from_slice(&[r.tkind, r.what, r.verdict, r.reason, class_of(r.what)]);
                    o[17..].fill(0);
                    n += 1;
                }
                let next = skip.min(total) + n;
                for (i, v) in [total as u32, next as u32, self.labels.replaced, self.labels.evicted, self.labels.refused, 0].iter().enumerate() {
                    out[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
                }
                (ST_OK, LABELS_HDR + n * LABEL_REC)
            }
            CMD_ACCESS_EVENTS => (access_events(&mut self.access, inb), 0),
            CMD_ACCESS if access_asked(inb) && out.len() >= ACCESS_HDR => (ST_OK, access_page(&self.access, inb, out)),
            CMD_RESET if inb.is_empty() => {
                self.labels.clear();
                self.labels_live = false;
                self.access.clear();
                self.tab.init(p);
                self.resets = self.resets.wrapping_add(1);
                (ST_OK, 0)
            }
            CMD_SWEEP..=CMD_RESET | CMD_LABEL..=CMD_EXPLAIN | CMD_ACCESS..=CMD_FORGET => (ST_BAD_INPUT, 0), // a known command with the wrong lengths
            _ => (ST_BAD_CMD, 0),
        }
    }
}

/// One record of `CMD_LABELS`, with its class.
pub fn decode_label(b: &[u8]) -> Option<(Rec, u8)> {
    (b.len() == LABEL_REC && b[17..] == [0; 7]).then(|| (Rec { target: le64(b), ts: le32(&b[8..]), tkind: b[12], what: b[13], verdict: b[14], reason: b[15] }, b[16]))
}

/// One record of `CMD_ACCESS`, with its class (the kernel side: what the server returns is untrusted).
pub fn decode_access(b: &[u8]) -> Option<(Acc, u8)> {
    if b.len() != ACCESS_REC || b[31] != 0 || !(K_SIGNED_IN..=K_DID).contains(&b[26]) || b[30] != crate::accesstab::class_of(b[26]) {
        return None;
    }
    let r = Acc { session: le64(b), target: le64(&b[8..]), first: le32(&b[16..]), last: le32(&b[20..]), count: le16(&b[24..]), kind: b[26], okind: b[27], act: b[28], res: b[29], pad: [0; 2] };
    (r.count > 0 && (r.session == 0) == (r.kind == K_REFUSED_AT)).then_some((r, b[30]))
}

/// One record of `CMD_ACCESS_EVENTS`.
pub fn encode_access(kind: u8, session: u64, okind: u8, target: u64, act: u8, res: u8, ts: u32) -> [u8; ACCESS_EV] {
    let mut b = [0u8; ACCESS_EV];
    b[0..8].copy_from_slice(&session.to_le_bytes());
    b[8..16].copy_from_slice(&target.to_le_bytes());
    b[16..20].copy_from_slice(&ts.to_le_bytes());
    b[20..24].copy_from_slice(&[kind, okind, act, res]);
    b
}

/// The IN of `CMD_LABEL`.
pub fn encode_label(tkind: u8, target: u64, verdict: u8, reason: u8, ts: u32) -> [u8; LABEL_IN] {
    let mut b = [0u8; LABEL_IN];
    b[..3].copy_from_slice(&[tkind, verdict, reason]);
    b[4..8].copy_from_slice(&ts.to_le_bytes());
    b[8..].copy_from_slice(&target.to_le_bytes());
    b
}

/// The IN of `CMD_OUTCOME`.
pub fn encode_outcome(what: u8, target: u64, ts: u32) -> [u8; LABEL_IN] {
    let mut b = [0u8; LABEL_IN];
    b[0] = what;
    b[4..8].copy_from_slice(&ts.to_le_bytes());
    b[8..].copy_from_slice(&target.to_le_bytes());
    b
}
