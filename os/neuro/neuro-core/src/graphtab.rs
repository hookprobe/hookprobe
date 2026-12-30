// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The evidence graph's fixed tables (ADR 0089 D5, Amendment A2): edges and nodes, no allocation.
//!
//! This is a bit-exact port of `tools/neuro-research/graph_table_ref.py`, which is the measured table of
//! `graph_budget3.py` plus the node buckets a fixed layout needs. That file is the specification;
//! `tests/graphtab.rs` replays its workload and checks every checkpoint.
//! One difference since 2026-12-29 (ADR 0089 A6): an event older than the edge's last one does not move `last` back
//! here. The reference takes every time as given; its workloads are in time order, so the checkpoints are the same.
//!
//! Edges: `asked` device -> name, `answered` name -> address, `connected` device -> address with the port
//! and protocol on the edge, and one "many ports" edge per (device, address, protocol) once the port cap is
//! reached.
//!
//! Rules (A2.2, A2.3):
//! - an edge has two candidate sets of 8, from the hash of (kind, from, to); a new edge goes in the emptier
//!   one; when both are full the least recently seen of the 16 is evicted;
//! - at most `port_cap` ports per (device, address, protocol) inside the window, then the "many ports" edge;
//! - a device holds at most `edge_quota` edges; at quota a new edge may only replace its own least recent
//!   entry in its two sets;
//! - a device may create at most `addr_quota` addresses and `name_quota` names; a node is charged to the
//!   device whose edge created it until its last edge is gone;
//! - a new node is refused when devices + addresses + names reach `N`, when names reach `name_cap`, or when
//!   both of its two buckets of 8 are full;
//! - a refused node or edge is counted, in total and per device; nothing is stored for it;
//! - `sweep` removes what was not seen for `window_s`.
//!
//! An entry is 16 bytes, and an all-zero table is an empty one, so a table can live in `.bss`.
//! For that, make the `static` with `zeroed()` and call `init` on it once: a `static` made with `new(A2)`
//! is not all zero (the parameters), so the whole table would be stored in the image.
//! `A2Tab` is 40,960 edges and 16,384 nodes: 896 KiB, plus under 4 KiB of counters.
//!
//! Limits, as measured:
//! - A node has 16 candidate slots and never moves, so the node table does not fill to its last slot. In the
//!   reference's stress workload it starts refusing nodes for a full bucket at about 86 % (14,000 of 16,384).
//!   The traffic Amendment A2 was measured on stays below 9,000 and loses nothing to this.
//! - Behind the crate feature `graphtab`, off by default. Not built into any image and not timed on the CM5. On the build host one call costs about 0.2 µs.
//! - The 64-byte name texts are not here: a name is its 64-bit id. The evidence class is stored per edge and set by the table's holder (`set_write_class`); there is no room in 16 bytes for a confidence.
//!
//! The table **stores and counts**. It decides nothing (ADR 0023, contract C9).

/// Devices the per-device counters cover: every `u8` index.
pub const DEVS: usize = 256;

/// Evidence classes (ADR 0089 D2). The class of an edge is the class of whoever wrote it. It is set by the
/// code that holds the table, from who is calling, and never read from a record.
pub const CLASS_UNSET: u8 = 0;
pub const CLASS_DECLARED: u8 = 1;
pub const CLASS_OBSERVED: u8 = 2;
pub const CLASS_VERIFIED: u8 = 3;
pub const CLASS_INFERRED: u8 = 4;
const WAYS: usize = 8;
const BUCKET: usize = 8;

const K_EMPTY: u8 = 0;
const K_ASKED: u8 = 1;
const K_ANSWERED: u8 = 2;
const K_TCP: u8 = 3;
const K_UDP: u8 = 4;
// "many ports" is the connection kind + 2: 5 for TCP, 6 for UDP.

const N_ADDR: u8 = 1;
const N_NAME: u8 = 2;

/// What an edge says. The numbers are the reference's (`graph_budget3.py`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    Asked = 0,
    Answered = 1,
    Tcp = 2,
    Udp = 3,
    ManyTcp = 4,
    ManyUdp = 5,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// The sizes that are not array lengths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub edge_quota: u16,
    pub addr_quota: u16,
    pub name_quota: u16,
    pub name_cap: u16,
    pub port_cap: u8,
    pub window_s: u32,
}

/// Amendment A2.
pub const A2: Params =
    Params { edge_quota: 4096, addr_quota: 3072, name_quota: 1024, name_cap: 2048, port_cap: 4, window_s: 7 * 86_400 };

/// 16 bytes. `from` is the device index, or the name's node slot for `answered`; `to` is a node slot.
#[derive(Clone, Copy)]
struct Edge {
    last: u32,
    from: u16,
    to: u16,
    port: u16,
    first_h: u16,
    count: u16,
    kind: u8,
    class: u8,
}

impl Edge {
    const EMPTY: Edge = Edge { last: 0, from: 0, to: 0, port: 0, first_h: 0, count: 0, kind: K_EMPTY, class: 0 };
}

/// 16 bytes. A node never moves, so an edge can name it by slot.
#[derive(Clone, Copy)]
struct Node {
    id: u64,
    first_s: u32,
    refs: u16,
    by: u8,
    kind: u8,
}

impl Node {
    const EMPTY: Node = Node { id: 0, first_s: 0, refs: 0, by: 0, kind: K_EMPTY };
}

/// Why something was not stored, and what was pushed out. Totals since the table was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// An edge pushed out of a full pair of sets.
    pub evictions: u64,
    /// ... while it was still inside the window.
    pub premature: u64,
    /// A connection folded into a "many ports" edge.
    pub folded_ports: u64,
    /// A device at its edge quota replaced one of its own edges.
    pub quota_replacements: u64,
    /// A device at its edge quota had none of its own in reach: the edge was dropped.
    pub edge_quota_drop: u64,
    /// A device at its address or name quota: the node, and so the edge, was refused.
    pub node_quota_drop: u64,
    /// The node table or the name table was full.
    pub cap_drop: u64,
    /// Both of the node's buckets were full.
    pub bucket_drop: u64,
}

/// One stored edge, with ids instead of slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EdgeView {
    pub kind: Kind,
    /// The device index, or the name id for `Answered`.
    pub from: u64,
    /// The name id for `Asked`, otherwise the address id.
    pub to: u64,
    pub port: u16,
    /// Seconds, as given to the call that last saw it.
    pub last: u32,
    /// Times it was seen, saturating.
    pub count: u16,
    /// The hour it was first seen (seconds / 3600, the low 16 bits).
    pub first_h: u16,
    /// The evidence class (ADR 0089 D2): one of the `CLASS_*` numbers, as `set_write_class` stood when the
    /// edge was created. A later sighting does not change it (D2 rule 2, no promotion in place).
    pub class: u8,
}

/// Which step of `walk` an edge belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hop {
    /// An edge the device holds.
    Own,
    /// An `answered` edge to an address the device connected to. `asked`: the device asked for that name.
    Named { asked: bool },
}

/// One stored node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NodeView {
    pub is_name: bool,
    pub id: u64,
    pub refs: u16,
    /// The device it is charged to.
    pub by: u8,
    /// Seconds, when it was created.
    pub first_s: u32,
}

pub struct GraphTab<const E: usize, const N: usize> {
    edges: [Edge; E],
    nodes: [Node; N],
    cnt: [u16; DEVS],
    n_addr: [u16; DEVS],
    n_name: [u16; DEVS],
    refused: [u32; DEVS],
    seen: [u64; DEVS / 64],
    devs: u32,
    addrs: u32,
    names: u32,
    used: u32,
    p: Params,
    write_class: u8,
    pub c: Counters,
}

/// The table of Amendment A2.
pub type A2Tab = GraphTab<40960, 16384>;

/// The reference's `mix3`.
fn mix3(k: u64, a: u64, b: u64) -> u64 {
    let mut h = (k.wrapping_add(1)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ a.wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ b.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 29;
    h = h.wrapping_mul(0xD6E8_FEB8_6659_FD93);
    h ^ (h >> 32)
}

fn two(h: u64, n: usize) -> (usize, usize) {
    let i1 = (h % n as u64) as usize;
    let i2 = ((h >> 32) % n as u64) as usize;
    (i1, if i2 != i1 { i2 } else { (i1 + 1) % n })
}

/// One device that used a place (`GraphTab::users`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User {
    pub dev: u8,
    /// `ASKED`, `TCP`, `UDP`, or more than one of them.
    pub how: u8,
    /// As in [`EdgeView`]: the hour of the first, the second of the last, how often.
    pub first_h: u16,
    pub last: u32,
    pub count: u32,
}

impl User {
    pub const ASKED: u8 = 1;
    pub const TCP: u8 = 2;
    pub const UDP: u8 = 4;
    const NONE: User = User { dev: 0, how: 0, first_h: 0, last: 0, count: 0 };
}

impl<const E: usize, const N: usize> GraphTab<E, N> {
    const SETS: usize = E / WAYS;
    const BUCKETS: usize = N / BUCKET;
    const _CHECK: () = assert!(E.is_multiple_of(WAYS) && N.is_multiple_of(BUCKET) && E / WAYS >= 2 && N / BUCKET >= 2 && N <= 65_536);

    /// An empty table whose bytes are all zero, parameters included, so a `static` made from it takes no
    /// room in the image (`.bss`). It stores nothing until `init` gives it its parameters: every quota is 0.
    pub const fn zeroed() -> Self {
        Self::new(Params { edge_quota: 0, addr_quota: 0, name_quota: 0, name_cap: 0, port_cap: 0, window_s: 0 })
    }

    /// Empty the table where it stands and set its parameters. Nothing of the table's size goes on the
    /// stack. After it the table is the one `new(p)` makes.
    pub fn init(&mut self, p: Params) {
        self.edges.fill(Edge::EMPTY);
        self.nodes.fill(Node::EMPTY);
        self.cnt.fill(0);
        self.n_addr.fill(0);
        self.n_name.fill(0);
        self.refused.fill(0);
        self.seen.fill(0);
        (self.devs, self.addrs, self.names, self.used) = (0, 0, 0, 0);
        self.p = p;
        self.write_class = CLASS_UNSET;
        self.c = Counters::default();
    }

    pub const fn new(p: Params) -> Self {
        let () = Self::_CHECK;
        GraphTab {
            edges: [Edge::EMPTY; E],
            nodes: [Node::EMPTY; N],
            cnt: [0; DEVS],
            n_addr: [0; DEVS],
            n_name: [0; DEVS],
            refused: [0; DEVS],
            seen: [0; DEVS / 64],
            devs: 0,
            addrs: 0,
            names: 0,
            used: 0,
            p,
            write_class: 0,
            c: Counters {
                evictions: 0,
                premature: 0,
                folded_ports: 0,
                quota_replacements: 0,
                edge_quota_drop: 0,
                node_quota_drop: 0,
                cap_drop: 0,
                bucket_drop: 0,
            },
        }
    }

    /// The evidence class new edges get from now on (a `CLASS_*` number; anything else is `CLASS_UNSET`).
    /// For `answered` it also selects which edge a sighting touches (see `answered`).
    /// The holder of the table calls this from who the writer is, never from a field the writer sent.
    pub fn set_write_class(&mut self, class: u8) {
        self.write_class = if class <= CLASS_INFERRED { class } else { CLASS_UNSET };
    }

    // ---- what is in the table ---------------------------------------------------------------------------
    pub fn edge_count(&self) -> u32 {
        self.used
    }
    pub fn addr_count(&self) -> u32 {
        self.addrs
    }
    pub fn name_count(&self) -> u32 {
        self.names
    }
    /// Devices that have held an edge.
    pub fn device_count(&self) -> u32 {
        self.devs
    }
    /// Edges this device holds.
    pub fn device_edges(&self, dev: u8) -> u16 {
        self.cnt[dev as usize]
    }
    /// (addresses, names) charged to this device.
    pub fn device_nodes(&self, dev: u8) -> (u16, u16) {
        (self.n_addr[dev as usize], self.n_name[dev as usize])
    }
    /// Edges of this device that were not stored, for any reason. Saturating.
    pub fn device_refused(&self, dev: u8) -> u32 {
        self.refused[dev as usize]
    }
    pub fn has_addr(&self, addr: u64) -> bool {
        self.node_find(N_ADDR, addr).is_some()
    }

    fn view(&self, e: &Edge) -> EdgeView {
        let to = self.nodes[e.to as usize].id;
        let from = if e.kind == K_ANSWERED { self.nodes[e.from as usize].id } else { e.from as u64 };
        let kind = match e.kind {
            K_ASKED => Kind::Asked,
            K_ANSWERED => Kind::Answered,
            K_TCP => Kind::Tcp,
            K_UDP => Kind::Udp,
            5 => Kind::ManyTcp,
            _ => Kind::ManyUdp,
        };
        EdgeView { kind, from, to, port: e.port, last: e.last, count: e.count, first_h: e.first_h, class: e.class }
    }

    /// Every stored edge, in table order.
    pub fn edges(&self) -> impl Iterator<Item = EdgeView> + '_ {
        self.edges.iter().filter(|e| e.kind != K_EMPTY).map(move |e| self.view(e))
    }

    /// The two-hop walk from a device (ADR 0089 D5: the walk from a detection). It calls `f` with:
    /// - `Hop::Own`: every edge the device holds (the names it asked for, the addresses it connected to);
    /// - `Hop::Named { asked }`: every `answered` edge whose address the device connected to, which is the
    ///   name that address was reached under. `asked` says the device also holds an `asked` edge to that name.
    ///
    /// The order is table order. Two passes over the edge table, whatever the device holds; 8 KiB of stack.
    pub fn walk(&self, dev: u8, mut f: impl FnMut(Hop, EdgeView)) {
        let mut mark = [0u64; 65_536 / 64]; // node slots the device's own edges point at
        for e in self.edges.iter() {
            if e.kind != K_EMPTY && e.kind != K_ANSWERED && e.from == dev as u16 {
                mark[e.to as usize / 64] |= 1 << (e.to % 64);
                f(Hop::Own, self.view(e));
            }
        }
        let on = |slot: u16| mark[slot as usize / 64] >> (slot % 64) & 1 == 1;
        for e in self.edges.iter() {
            if e.kind == K_ANSWERED && on(e.to) {
                f(Hop::Named { asked: on(e.from) }, self.view(e));
            }
        }
    }

    /// What the table holds about one device and one address (the incident view: a detection names a
    /// device and a destination). It calls `f` with the edges of `walk(dev)` that concern `addr`, in the
    /// same form: `Hop::Own` for the device's connections to the address and for the names it asked for
    /// that the address was reached under; `Hop::Named` for the `answered` edges to the address. Returns how
    /// many **other** devices hold a connection to the address. An address the table does not hold gives
    /// nothing and 0. Three passes over the edge table; 4 KiB of stack.
    pub fn explain(&self, dev: u8, addr: u64, mut f: impl FnMut(Hop, EdgeView)) -> u32 {
        let Some(slot) = self.node_find(N_ADDR, addr) else {
            return 0;
        };
        const { assert!(N <= 16_384) }; // the two maps below are sized for A2's node table: 4 KiB of stack
        let mut named = [0u64; 16_384 / 64]; // name slots with an answered edge to the address
        let mut asked = [0u64; 16_384 / 64]; // of those, the ones the device asked for
        let mut others = [0u64; DEVS / 64];
        for e in self.edges.iter() {
            if e.kind == K_ANSWERED && e.to == slot {
                named[e.from as usize / 64] |= 1 << (e.from % 64);
            } else if e.kind != K_EMPTY && e.kind != K_ASKED && e.kind != K_ANSWERED && e.to == slot && e.from != dev as u16 {
                others[e.from as usize / 64] |= 1 << (e.from % 64);
            }
        }
        for e in self.edges.iter() {
            if e.kind == K_EMPTY || e.kind == K_ANSWERED || e.from != dev as u16 {
                continue;
            }
            if e.kind == K_ASKED {
                if named[e.to as usize / 64] >> (e.to % 64) & 1 == 1 {
                    asked[e.to as usize / 64] |= 1 << (e.to % 64);
                    f(Hop::Own, self.view(e));
                }
            } else if e.to == slot {
                f(Hop::Own, self.view(e));
            }
        }
        for e in self.edges.iter() {
            if e.kind == K_ANSWERED && e.to == slot {
                f(Hop::Named { asked: asked[e.from as usize / 64] >> (e.from % 64) & 1 == 1 }, self.view(e));
            }
        }
        others.iter().map(|w| w.count_ones()).sum()
    }

    /// Which devices used a place: connected to the address, or asked for the name. `f` gets each device once, by its number, with all its edges to
    /// the place as one. A name does not count the devices that only connected to one of its addresses: other names have the same address.
    /// One pass over the edge table; 3 KiB of stack.
    pub fn users(&self, is_name: bool, id: u64, mut f: impl FnMut(User)) {
        let Some(slot) = self.node_find(if is_name { N_NAME } else { N_ADDR }, id) else {
            return;
        };
        let mut all = [User::NONE; DEVS];
        for e in self.edges.iter() {
            if e.kind == K_EMPTY || e.kind == K_ANSWERED || e.to != slot {
                continue;
            }
            let u = &mut all[e.from as usize % DEVS];
            // hours wrap after 7 years; the one that lies further back is the first
            if u.how == 0 || e.first_h.wrapping_sub(u.first_h) > u16::MAX / 2 {
                u.first_h = e.first_h;
            }
            u.dev = e.from as u8;
            u.how |= match e.kind {
                K_ASKED => User::ASKED,
                K_UDP => User::UDP,
                k if k == K_UDP + 2 => User::UDP, // many ports
                _ => User::TCP,
            };
            u.last = u.last.max(e.last);
            u.count += u32::from(e.count);
        }
        all.into_iter().filter(|u| u.how != 0).for_each(&mut f);
    }

    /// Every stored node, in table order.
    pub fn nodes(&self) -> impl Iterator<Item = NodeView> + '_ {
        self.nodes
            .iter()
            .filter(|n| n.kind != K_EMPTY)
            .map(|n| NodeView { is_name: n.kind == N_NAME, id: n.id, refs: n.refs, by: n.by, first_s: n.first_s })
    }

    // ---- nodes ------------------------------------------------------------------------------------------
    fn buckets(kind: u8, id: u64) -> (usize, usize) {
        two(mix3(if kind == N_NAME { 9 } else { 8 }, id, 0), Self::BUCKETS)
    }

    fn node_find(&self, kind: u8, id: u64) -> Option<u16> {
        let (b1, b2) = Self::buckets(kind, id);
        for b in [b1, b2] {
            #[allow(clippy::needless_range_loop)] // written this way when it was measured on the CM5
            for s in b * BUCKET..(b + 1) * BUCKET {
                let n = &self.nodes[s];
                if n.kind == kind && n.id == id {
                    return Some(s as u16);
                }
            }
        }
        None
    }

    fn bucket_len(&self, b: usize) -> usize {
        self.nodes[b * BUCKET..(b + 1) * BUCKET].iter().filter(|n| n.kind != K_EMPTY).count()
    }

    /// May `by` create one more node of this kind? Counts the refusal. The order is the reference's:
    /// the device's quota, the caps, the buckets.
    fn admit(&mut self, kind: u8, id: u64, by: u8) -> bool {
        let is_name = kind == N_NAME;
        let (held, quota) = if is_name {
            (self.n_name[by as usize], self.p.name_quota)
        } else {
            (self.n_addr[by as usize], self.p.addr_quota)
        };
        if held >= quota {
            self.c.node_quota_drop += 1;
            return false;
        }
        let devs = self.devs + u32::from(!self.dev_seen(by));
        if self.addrs + self.names + devs >= N as u32 || (is_name && self.names >= self.p.name_cap as u32) {
            self.c.cap_drop += 1;
            return false;
        }
        let (b1, b2) = Self::buckets(kind, id);
        if self.bucket_len(b1).min(self.bucket_len(b2)) >= BUCKET {
            self.c.bucket_drop += 1;
            return false;
        }
        true
    }

    /// The node's slot with one more reference; it is created, charged to `by`, when it is not there.
    fn node_ref(&mut self, kind: u8, id: u64, by: u8, ts: u32) -> Option<u16> {
        if let Some(s) = self.node_find(kind, id) {
            let n = &mut self.nodes[s as usize];
            n.refs = n.refs.saturating_add(1);
            return Some(s);
        }
        let (b1, b2) = Self::buckets(kind, id);
        let b = if self.bucket_len(b1) <= self.bucket_len(b2) { b1 } else { b2 };
        let s = (b * BUCKET..(b + 1) * BUCKET).find(|&s| self.nodes[s].kind == K_EMPTY)?;
        self.nodes[s] = Node { id, first_s: ts, refs: 1, by, kind };
        if kind == N_NAME {
            self.names += 1;
            self.n_name[by as usize] = self.n_name[by as usize].saturating_add(1);
        } else {
            self.addrs += 1;
            self.n_addr[by as usize] = self.n_addr[by as usize].saturating_add(1);
        }
        Some(s as u16)
    }

    fn node_unref(&mut self, slot: u16) {
        let n = &mut self.nodes[slot as usize];
        n.refs -= 1;
        if n.refs == 0 {
            let (kind, by) = (n.kind, n.by as usize);
            *n = Node::EMPTY;
            if kind == N_NAME {
                self.names -= 1;
                self.n_name[by] -= 1;
            } else {
                self.addrs -= 1;
                self.n_addr[by] -= 1;
            }
        }
    }

    // ---- edges ------------------------------------------------------------------------------------------
    fn set_len(&self, set: usize) -> usize {
        self.edges[set * WAYS..(set + 1) * WAYS].iter().take_while(|e| e.kind != K_EMPTY).count()
    }

    fn edge_find(&self, kind: u8, from: u16, to: u16, port: u16, sets: (usize, usize)) -> Option<usize> {
        for set in [sets.0, sets.1] {
            for i in set * WAYS..(set + 1) * WAYS {
                let e = &self.edges[i];
                if e.kind == K_EMPTY {
                    break;
                }
                // An answered edge is also told apart by its class: the same name and address written with
                // two classes are two edges (ADR 0089 D2 rule 2, no promotion in place).
                if e.kind == kind && e.from == from && e.to == to && e.port == port && (kind != K_ANSWERED || e.class == self.write_class) {
                    return Some(i);
                }
            }
        }
        None
    }

    /// Take the entry at `i` out of its set, keeping the order of the rest, and drop its references.
    fn edge_remove(&mut self, i: usize) {
        let e = self.edges[i];
        let end = (i / WAYS + 1) * WAYS;
        let mut j = i;
        while j + 1 < end && self.edges[j + 1].kind != K_EMPTY {
            self.edges[j] = self.edges[j + 1];
            j += 1;
        }
        self.edges[j] = Edge::EMPTY;
        self.used -= 1;
        if e.kind == K_ANSWERED {
            self.node_unref(e.from);
        } else {
            self.cnt[e.from as usize] -= 1;
        }
        self.node_unref(e.to);
    }

    /// The least recently seen entry of the two sets that `pick` accepts; the earlier one on a tie.
    fn oldest(&self, sets: (usize, usize), pick: impl Fn(&Edge) -> bool) -> Option<usize> {
        let mut best: Option<usize> = None;
        for set in [sets.0, sets.1] {
            for i in set * WAYS..(set + 1) * WAYS {
                let e = &self.edges[i];
                if e.kind == K_EMPTY {
                    break;
                }
                if pick(e) && best.is_none_or(|b| e.last < self.edges[b].last) {
                    best = Some(i);
                }
            }
        }
        best
    }

    fn dev_seen(&self, dev: u8) -> bool {
        self.seen[dev as usize / 64] >> (dev % 64) & 1 == 1
    }

    fn refuse(&mut self, by: u8) {
        self.refused[by as usize] = self.refused[by as usize].saturating_add(1);
    }

    /// Store a new edge. `key` is the reference's (kind, a, b, port): (device, name) for asked,
    /// (name, address) for answered, (device, address) for a connection. `by` is the device that caused it.
    fn insert(&mut self, key: (u8, u64, u64, u16), h: u64, ts: u32, by: u8) {
        let (kind, a, b, port) = key;
        let name = match kind {
            K_ASKED => Some(b),
            K_ANSWERED => Some(a),
            _ => None,
        };
        let addr = if kind == K_ASKED { None } else { Some(b) };
        if let Some(id) = name {
            if self.node_find(N_NAME, id).is_none() && !self.admit(N_NAME, id, by) {
                return self.refuse(by);
            }
        }
        if let Some(id) = addr {
            if self.node_find(N_ADDR, id).is_none() && !self.admit(N_ADDR, id, by) {
                return self.refuse(by);
            }
        }
        let sets = two(h, Self::SETS);
        let owner = if kind == K_ANSWERED { None } else { Some(a as u16) };
        if let Some(o) = owner {
            if self.cnt[o as usize] >= self.p.edge_quota {
                match self.oldest(sets, |e| e.kind != K_ANSWERED && e.from == o) {
                    None => {
                        self.c.edge_quota_drop += 1;
                        return self.refuse(by);
                    }
                    Some(i) => {
                        self.edge_remove(i);
                        self.c.quota_replacements += 1;
                    }
                }
            }
        }
        let mut set = if self.set_len(sets.0) <= self.set_len(sets.1) { sets.0 } else { sets.1 };
        if self.set_len(set) >= WAYS {
            if let Some(v) = self.oldest(sets, |_| true) {
                set = v / WAYS;
                self.c.evictions += 1;
                if ts.saturating_sub(self.edges[v].last) < self.p.window_s {
                    self.c.premature += 1;
                }
                self.edge_remove(v);
            }
        }
        // The address before the name: the reference's order, and the one that always finds a slot.
        let ad = addr.map(|id| self.node_ref(N_ADDR, id, by, ts));
        let nm = name.map(|id| self.node_ref(N_NAME, id, by, ts));
        let (from, to) = match (kind, nm, ad) {
            (K_ASKED, Some(Some(n)), _) => (a as u16, n),
            (K_ANSWERED, Some(Some(n)), Some(Some(d))) => (n, d),
            (_, None, Some(Some(d))) => (a as u16, d),
            _ => {
                // No slot for a node that was admitted. The reference proves this cannot happen; if it
                // ever does, nothing is stored and the references taken above are given back.
                debug_assert!(false, "graphtab: an admitted node found no slot");
                if let Some(Some(d)) = ad {
                    self.node_unref(d);
                }
                if let Some(Some(n)) = nm {
                    self.node_unref(n);
                }
                self.c.bucket_drop += 1;
                return self.refuse(by);
            }
        };
        let at = set * WAYS + self.set_len(set);
        self.edges[at] = Edge { last: ts, from, to, port, first_h: (ts / 3600) as u16, count: 1, kind, class: self.write_class };
        self.used += 1;
        if let Some(o) = owner {
            self.cnt[o as usize] += 1;
            if !self.dev_seen(o as u8) {
                self.seen[o as usize / 64] |= 1 << (o % 64);
                self.devs += 1;
            }
        }
    }

    /// Seen again. An event older than the last one (a refill from a store that arrives after live traffic) counts,
    /// and may move the first hour back; it never moves `last` back.
    fn touch(&mut self, i: usize, ts: u32) {
        let e = &mut self.edges[i];
        if ts >= e.last {
            e.last = ts;
        } else {
            // hours are 16 bits and wrap: compared as distances before `last`
            let (last_h, h) = ((e.last / 3600) as u16, (ts / 3600) as u16);
            if last_h.wrapping_sub(h) > last_h.wrapping_sub(e.first_h) {
                e.first_h = h;
            }
        }
        e.count = e.count.saturating_add(1);
    }

    // ---- the three observations, and expiry -------------------------------------------------------------
    /// `dev` sent a DNS query for `name` (the 64-bit id of the registered domain) at `ts` seconds.
    pub fn asked(&mut self, dev: u8, name: u64, ts: u32) {
        let h = mix3(0, dev as u64, name);
        if let Some(n) = self.node_find(N_NAME, name) {
            if let Some(i) = self.edge_find(K_ASKED, dev as u16, n, 0, two(h, Self::SETS)) {
                return self.touch(i, ts);
            }
        }
        self.insert((K_ASKED, dev as u64, name, 0), h, ts, dev);
    }

    /// `dev` opened a connection to `addr` (the 64-bit id of the address). Returns whether the address is
    /// a node afterwards, which is the condition for `answered`.
    pub fn connected(&mut self, dev: u8, addr: u64, proto: Proto, port: u16, ts: u32) -> bool {
        let kind = if proto == Proto::Tcp { K_TCP } else { K_UDP };
        let h = mix3(kind as u64 - 1, dev as u64, addr);
        let sets = two(h, Self::SETS);
        let from = dev as u16;
        if let Some(a) = self.node_find(N_ADDR, addr) {
            if let Some(i) = self.edge_find(kind, from, a, port, sets) {
                if ts.saturating_sub(self.edges[i].last) < self.p.window_s {
                    self.touch(i, ts);
                    return true;
                }
                self.edge_remove(i); // not seen for a window: it counts as gone, and may take its node with it
            }
        }
        let mut live = 0usize;
        let mut many = None;
        if let Some(a) = self.node_find(N_ADDR, addr) {
            for set in [sets.0, sets.1] {
                for i in set * WAYS..(set + 1) * WAYS {
                    let e = &self.edges[i];
                    if e.kind == K_EMPTY {
                        break;
                    }
                    if e.from == from && e.to == a {
                        if e.kind == kind && ts.saturating_sub(e.last) < self.p.window_s {
                            live += 1;
                        } else if e.kind == kind + 2 {
                            many = Some(i);
                        }
                    }
                }
            }
        }
        if live >= self.p.port_cap as usize {
            self.c.folded_ports += 1;
            match many {
                Some(i) => self.touch(i, ts),
                None => self.insert((kind + 2, dev as u64, addr, 0), h, ts, dev),
            }
        } else {
            self.insert((kind, dev as u64, addr, port), h, ts, dev);
        }
        self.has_addr(addr)
    }

    /// The name `by` was given for `addr`, written when `by` connects to it (call after `connected` returned
    /// true). Ignored when the address is not a node.
    ///
    /// The write class is part of this edge's identity. A name the connection itself said (write class
    /// `Observed`) and the same name joined through the answer memory (`Inferred`) are two edges beside each
    /// other, each touched only by its own kind of sighting; neither is ever rewritten as the other.
    pub fn answered(&mut self, name: u64, addr: u64, by: u8, ts: u32) {
        let Some(a) = self.node_find(N_ADDR, addr) else { return };
        let h = mix3(1, name, addr);
        if let Some(n) = self.node_find(N_NAME, name) {
            if let Some(i) = self.edge_find(K_ANSWERED, n, a, 0, two(h, Self::SETS)) {
                return self.touch(i, ts);
            }
        }
        self.insert((K_ANSWERED, name, addr, 0), h, ts, by);
    }

    /// Remove every edge not seen for a window, and the nodes that leaves without an edge.
    pub fn sweep(&mut self, now: u32) {
        self.remove_where(|t, e| now.saturating_sub(e.last) >= t.p.window_s);
    }

    /// Forget one device: its edges, the addresses and names that only it used, and its counters. Its number may then stand for another device.
    ///
    /// An `answered` edge does not say who caused it. It goes too when no other device connected to its address, or when `dev` brought its
    /// name and no other device asked for that name. That can take a name that another device said without asking for it; it comes back
    /// with the next connection, while a trace of the forgotten device would stay. Three passes; 4 KiB of stack.
    pub fn forget(&mut self, dev: u8) {
        self.remove_where(|_, e| e.kind != K_ANSWERED && e.from == u16::from(dev));
        const { assert!(N <= 16_384) };
        let mut used = [0u64; 16_384 / 64]; // addresses and names that another device still uses itself
        for i in 0..E {
            let e = self.edges[i];
            if e.kind != K_EMPTY && e.kind != K_ANSWERED {
                used[e.to as usize / 64] |= 1 << (e.to % 64);
                // what `dev` brought is charged to one that uses it from now on
                let n = &mut self.nodes[e.to as usize];
                if n.by == dev {
                    n.by = e.from as u8;
                    let count = if n.kind == N_NAME { &mut self.n_name } else { &mut self.n_addr };
                    count[dev as usize] -= 1;
                    count[e.from as usize] += 1;
                }
            }
        }
        let on = |slot: u16| used[slot as usize / 64] >> (slot % 64) & 1 == 1;
        self.remove_where(|t, e| e.kind == K_ANSWERED && (!on(e.to) || t.nodes[e.from as usize].by == dev));
        self.refused[dev as usize] = 0;
        if self.dev_seen(dev) {
            self.seen[dev as usize / 64] &= !(1 << (dev % 64));
            self.devs -= 1;
        }
    }

    fn remove_where(&mut self, gone: impl Fn(&Self, &Edge) -> bool) {
        for set in 0..Self::SETS {
            let mut i = set * WAYS;
            while i < (set + 1) * WAYS && self.edges[i].kind != K_EMPTY {
                if gone(self, &self.edges[i]) {
                    self.edge_remove(i);
                } else {
                    i += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Params = Params { edge_quota: 1000, addr_quota: 1000, name_quota: 1000, name_cap: 64, port_cap: 4, window_s: 100 };

    #[test]
    fn an_edge_keeps_the_class_it_was_created_with() {
        let mut t: GraphTab<64, 64> = GraphTab::new(A2);
        t.connected(1, 77, Proto::Tcp, 443, 10);
        t.set_write_class(CLASS_OBSERVED);
        t.connected(1, 77, Proto::Tcp, 443, 11); // seen again: no promotion in place
        t.connected(1, 78, Proto::Tcp, 443, 12);
        t.set_write_class(200); // not a class
        t.connected(1, 79, Proto::Tcp, 443, 13);
        let class_of = |t: &GraphTab<64, 64>, to: u64| t.edges().find(|e| e.to == to).unwrap().class;
        assert_eq!((class_of(&t, 77), class_of(&t, 78), class_of(&t, 79)), (CLASS_UNSET, CLASS_OBSERVED, CLASS_UNSET));
        assert_eq!(t.edge_count(), 3);
        // One name and address, written with two classes: two edges, each touched by its own class only.
        t.set_write_class(CLASS_INFERRED);
        t.answered(5, 77, 1, 30);
        t.set_write_class(CLASS_OBSERVED);
        t.answered(5, 77, 1, 31);
        t.answered(5, 77, 1, 32);
        t.set_write_class(CLASS_INFERRED);
        t.answered(5, 77, 1, 33);
        let ans = |t: &GraphTab<64, 64>, class: u8| t.edges().find(|e| e.kind == Kind::Answered && e.class == class).map(|e| (e.last, e.count));
        assert_eq!((ans(&t, CLASS_INFERRED), ans(&t, CLASS_OBSERVED)), (Some((33, 2)), Some((32, 2))));
        assert_eq!(t.edges().filter(|e| e.kind == Kind::Answered).count(), 2);
        assert_eq!(t.nodes().find(|n| n.is_name && n.id == 5).unwrap().refs, 2, "both hold the name node");
        t.sweep(32 + 7 * 86_400); // the Observed one (last 32) is a window old and goes; the Inferred one (last 33) stays
        assert_eq!((ans(&t, CLASS_INFERRED).is_some(), ans(&t, CLASS_OBSERVED)), (true, None));
        t.set_write_class(CLASS_INFERRED);
        t.init(A2);
        t.connected(1, 80, Proto::Tcp, 443, 14);
        assert_eq!(t.edges().next().unwrap().class, CLASS_UNSET, "init forgets the class too");
    }

    #[test]
    fn entries_are_16_bytes() {
        assert_eq!(core::mem::size_of::<Edge>(), 16);
        assert_eq!(core::mem::size_of::<Node>(), 16);
        let t = core::mem::size_of::<A2Tab>();
        assert!((896 * 1024..900 * 1024).contains(&t), "{t}");
    }

    #[test]
    fn a_repeat_updates_and_adds_nothing() {
        let mut t: GraphTab<64, 64> = GraphTab::new(P);
        assert!(t.connected(1, 77, Proto::Tcp, 443, 10));
        assert!(t.connected(1, 77, Proto::Tcp, 443, 20));
        t.asked(1, 5, 11);
        t.asked(1, 5, 12);
        assert_eq!((t.edge_count(), t.addr_count(), t.name_count(), t.device_count()), (2, 1, 1, 1));
        let e: [EdgeView; 2] = {
            let mut v = [t.edges().next().unwrap(); 2];
            for (i, x) in t.edges().enumerate() {
                v[i] = x;
            }
            v.sort();
            v
        };
        assert_eq!(e[0], EdgeView { kind: Kind::Asked, from: 1, to: 5, port: 0, last: 12, count: 2, first_h: 0, class: 0 });
        assert_eq!(e[1], EdgeView { kind: Kind::Tcp, from: 1, to: 77, port: 443, last: 20, count: 2, first_h: 0, class: 0 });
    }

    #[test]
    fn an_older_event_never_makes_an_edge_older() {
        const H: u32 = 3600;
        let mut t: GraphTab<64, 64> = GraphTab::new(A2);
        t.asked(1, 5, 50 * H);
        t.asked(1, 5, 40 * H); // from a store, after the live one
        t.asked(1, 5, 45 * H);
        let e = t.edges().next().unwrap();
        assert_eq!((e.last, e.first_h, e.count), (50 * H, 40, 3));
        t.asked(1, 5, 60 * H);
        let e = t.edges().next().unwrap();
        assert_eq!((e.last, e.first_h, e.count), (60 * H, 40, 4));
        // across the wrap of the 16-bit hour
        let w = 65_536 * H;
        t.asked(2, 6, w + 2 * H);
        t.asked(2, 6, w - 3 * H);
        t.asked(2, 6, w + H);
        let e = t.edges().find(|e| e.from == 2).unwrap();
        assert_eq!((e.last, e.first_h), (w + 2 * H, 65_533));
    }

    #[test]
    fn the_port_cap_folds_into_one_edge() {
        let mut t: GraphTab<64, 64> = GraphTab::new(P);
        for port in 1..=10 {
            t.connected(1, 77, Proto::Tcp, port, port as u32);
        }
        assert_eq!((t.edge_count(), t.c.folded_ports, t.addr_count()), (5, 6, 1));
        let many = t.edges().find(|e| e.kind == Kind::ManyTcp).unwrap();
        assert_eq!((many.count, many.last), (6, 10));
        t.connected(1, 77, Proto::Udp, 53, 11); // the other protocol has its own count
        assert_eq!(t.edge_count(), 6);
        t.connected(1, 77, Proto::Tcp, 99, 1 + 100 + 5); // only ports seen inside the window count
        assert!(t.edges().any(|e| e.kind == Kind::Tcp && e.port == 99));
    }

    #[test]
    fn answered_needs_the_address_and_charges_the_device_that_connected() {
        let mut t: GraphTab<64, 64> = GraphTab::new(P);
        t.answered(5, 77, 2, 10);
        assert_eq!(t.edge_count(), 0);
        t.connected(2, 77, Proto::Tcp, 443, 11);
        t.answered(5, 77, 2, 11);
        assert_eq!((t.edge_count(), t.name_count(), t.device_nodes(2)), (2, 1, (1, 1)));
        assert_eq!(t.device_edges(2), 1); // an answered edge belongs to no device
    }

    #[test]
    fn quotas_refuse_and_count_per_device() {
        let p = Params { addr_quota: 3, name_quota: 2, ..P };
        let mut t: GraphTab<64, 64> = GraphTab::new(p);
        for i in 0..5 {
            t.connected(7, 100 + i, Proto::Tcp, 443, 1);
            t.asked(7, 200 + i, 1);
        }
        assert_eq!((t.addr_count(), t.name_count(), t.c.node_quota_drop, t.device_refused(7)), (3, 2, 5, 5));
        assert!(t.connected(8, 100, Proto::Tcp, 443, 2)); // a node that exists costs another device nothing
        assert_eq!(t.device_nodes(8), (0, 0));
        assert!(!t.connected(7, 104, Proto::Tcp, 443, 3));
    }

    #[test]
    fn the_caps_hold() {
        let p = Params { name_cap: 4, ..P };
        let mut t: GraphTab<256, 32> = GraphTab::new(p);
        for i in 0..10 {
            t.asked(1, 300 + i, 1);
        }
        assert_eq!((t.name_count(), t.c.cap_drop), (4, 6));
        for i in 0..100 {
            t.connected(2, 400 + i, Proto::Tcp, 443, 1);
        }
        assert!(t.addr_count() + t.name_count() + t.device_count() <= 32);
        assert!(t.c.cap_drop + t.c.bucket_drop >= 6 + 100 - 26);
    }

    #[test]
    fn sweep_frees_edges_and_their_nodes() {
        let mut t: GraphTab<64, 64> = GraphTab::new(P);
        t.connected(1, 77, Proto::Tcp, 443, 10);
        t.asked(1, 5, 60);
        t.sweep(110);
        assert_eq!((t.edge_count(), t.addr_count(), t.name_count(), t.device_nodes(1), t.device_edges(1)), (1, 0, 1, (0, 1), 1));
        t.sweep(160);
        assert_eq!((t.edge_count(), t.name_count()), (0, 0));
        assert!(t.edges().next().is_none() && t.nodes().next().is_none());
    }

    #[test]
    fn a_full_pair_of_sets_evicts_the_least_recent() {
        let mut t: GraphTab<16, 64> = GraphTab::new(P); // two sets: every edge has the same 16 entries
        for i in 0..16 {
            t.asked(1, 500 + i, 10 + i as u32);
        }
        assert_eq!((t.edge_count(), t.c.evictions), (16, 0));
        t.asked(1, 500, 40); // refresh the oldest
        t.asked(1, 999, 41);
        assert_eq!((t.edge_count(), t.c.evictions, t.c.premature), (16, 1, 1));
        assert!(t.edges().all(|e| e.to != 501) && t.edges().any(|e| e.to == 500));
        assert_eq!(t.name_count(), 16);
    }

    /// A device number and a node's slot are both small numbers in `from`. An `answered` edge comes from a name's slot and is no device's.
    #[test]
    fn a_name_in_a_low_slot_is_not_the_device_of_that_number() {
        let mut t: GraphTab<256, 64> = GraphTab::new(P);
        assert!(t.connected(200, 77, Proto::Tcp, 443, 1)); // the only device; every slot is below 64
        for i in 0..16 {
            t.answered(300 + i, 77, 200, 1);
        }
        for d in 0..=255u8 {
            let mut own = 0;
            let others = t.explain(d, 77, |h, _| own += u32::from(h == Hop::Own));
            assert_eq!((d, own, others), (d, u32::from(d == 200), u32::from(d != 200)));
        }
    }

    /// Connections on several ports are one user, first seen at the earliest of them, wherever each lies in the table.
    #[test]
    fn a_user_is_first_seen_at_its_earliest_connection() {
        let mut t: GraphTab<256, 64> = GraphTab::new(Params { port_cap: 100, ..P });
        for d in 0..8u8 {
            for i in 0..4u32 {
                assert!(t.connected(d, 77, Proto::Tcp, 1000 + i as u16, (5 - i) * 3600)); // the later call is the earlier hour
            }
        }
        let mut seen = 0;
        t.users(false, 77, |u| {
            assert_eq!((u.first_h, u.last, u.count), (2, 5 * 3600, 4));
            seen += 1;
        });
        assert_eq!(seen, 8);
    }

    /// The table counts a device that it sees for the first time as one more entry, and a device that it knows not again.
    #[test]
    fn the_last_free_entry_goes_to_a_device_that_is_known() {
        let fill = || {
            let mut t: GraphTab<256, 64> = GraphTab::new(P);
            let mut i = 0;
            while t.addr_count() + t.device_count() < 63 {
                i += 1;
                t.connected(1, 1000 + i, Proto::Tcp, 443, 1);
            }
            (t, i)
        };
        let (mut t, i) = fill();
        let drops = t.c.cap_drop;
        for x in 1..50 {
            assert!(!t.connected(2, 1000 + i + x, Proto::Tcp, 443, 2)); // the address and the device would be two
        }
        assert_eq!((t.c.cap_drop - drops, t.addr_count() + t.device_count()), (49, 63));
        assert!((1..50).any(|x| t.connected(1, 1000 + i + x, Proto::Tcp, 443, 2)), "one address of a known device fits");
    }

    /// The window is one rule everywhere: not seen for exactly `window_s` is gone.
    #[test]
    fn exactly_a_window_later_is_gone() {
        let mut t: GraphTab<64, 64> = GraphTab::new(P);
        t.connected(1, 77, Proto::Tcp, 443, 10);
        t.connected(1, 77, Proto::Tcp, 443, 109);
        assert_eq!(t.edges().next().unwrap().count, 2);
        t.connected(1, 77, Proto::Tcp, 443, 209);
        assert_eq!(t.edges().next().unwrap().count, 1, "a new connection, not the third of the old one");
        // old ports do not count towards the port cap
        let mut t: GraphTab<64, 64> = GraphTab::new(P);
        for p in 0..4 {
            t.connected(1, 77, Proto::Tcp, 80 + p, 10);
        }
        t.connected(1, 77, Proto::Tcp, 90, 110);
        assert_eq!((t.c.folded_ports, t.edges().filter(|e| e.kind == Kind::ManyTcp).count()), (0, 0));
        // an edge pushed out after a whole window was not pushed out early
        let mut t: GraphTab<16, 64> = GraphTab::new(P);
        for i in 0..16 {
            t.asked(1, 500 + i, 10);
        }
        t.asked(1, 999, 110);
        assert_eq!((t.c.evictions, t.c.premature), (1, 0));
    }

    #[test]
    fn the_first_hour_is_the_earliest_for_any_time() {
        for last in (3600 * 24..3600 * 24 * 40).step_by(97) { // a wrong hour for `last` shows only at some times
            let mut t: GraphTab<64, 64> = GraphTab::new(A2);
            for back in [0, 7_000, 40_000, 20_000] {
                t.asked(1, 5, last - back);
            }
            let e = t.edges().next().unwrap();
            assert_eq!((e.last, e.first_h, e.count), (last, ((last - 40_000) / 3600) as u16, 4));
        }
    }
}
