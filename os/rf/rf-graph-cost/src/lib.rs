// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What RF records would cost the evidence graph: a model to measure with, on the host.
//!
//! Backlog item G-2 ("measure graph cost of RF aggregates": nodes and edges for a stated
//! scenario, refusals counted), at its first validation level. Two parts:
//!
//! - [`plan`] turns one RF record into the graph writes it would cause, under one of two
//!   ways of storing routine measurements ([`Form`]).
//! - [`Ledger`] stores those writes under the rules ADR 0089 Amendment A2 accepted for the
//!   graph's tables, and counts what it holds, what it refuses and what it pushes out.
//!
//! # What this is not
//!
//! - **Not the graph table.** That is `os/neuro/neuro-core/src/graphtab.rs`. It holds
//!   three network edge kinds and no RF kind. This ledger follows the same rules (A2.2 and
//!   A2.3) for other kinds, so that a cost can be put in front of the operator before any
//!   kind is added. It is not a port of that file and its placement is not bit-exact with
//!   it.
//! - **Not a vocabulary.** The node and edge kinds here are a reading of ADR
//!   0089 Amendment A9 (the draft `rf-vocabulary` until 2027-01-02), which calls its own
//!   names provisional. That vocabulary is closed; adding a kind is the operator's
//!   amendment. Nothing here adds one.
//! - **Not a measurement of a site.** The scenarios in `tests/scenario.rs` are stated, not
//!   observed. No site survey exists.
//!
//! # The rules followed (ADR 0089 A2.2, A2.3)
//!
//! - A node lives only while an edge points at it. It is charged to the writer whose edge
//!   created it until its last edge is gone.
//! - A repeated edge of the same kind between the same two nodes updates its count and
//!   last-seen time. It adds nothing.
//! - An edge has two candidate sets of 8. A new edge goes in the emptier one. When both
//!   are full the least recently seen of the 16 is pushed out.
//! - A writer holds at most its edge quota. At quota a new edge may replace that writer's
//!   own least recent entry in its two sets; otherwise it is dropped and counted.
//! - A writer may create at most its node quota. A node has two candidate buckets of 8 and
//!   never moves. A node that is refused means the edge is not stored, and is counted.
//! - An entry not seen for the window is removed.
//!
//! Every entry is 16 bytes, as in the graph table, with the writer of an edge where that
//! table keeps a port. There is no spare byte for a confidence or for a privacy class;
//! the draft asks for both on RF records (see the README).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// Entries in one edge set and in one node bucket (A2.2 rule 1).
pub const WAYS: usize = 8;
/// Bytes one node or one edge takes (ADR 0089 D5).
pub const ENTRY_BYTES: usize = 16;
/// Writers the per-writer counters cover: every `u8`.
pub const OWNERS: usize = 256;

/// Amendment A2.1: node entries in the graph table.
pub const A2_NODES: usize = 16_384;
/// Amendment A2.1: edge entries in the graph table.
pub const A2_EDGES: usize = 40_960;
/// Amendment A2.2 rule 4: an entry not seen for seven days is removed.
pub const A2_WINDOW_S: u32 = 7 * 86_400;
/// Amendment A2.2 rule 3: edges one device may hold.
pub const A2_DEVICE_EDGES: u16 = 4_096;
/// Amendment A2.3 rule 1: nodes one device may create (3,072 addresses and 1,024 names).
pub const A2_DEVICE_NODES: u16 = 4_096;

/// ADR 0089 D2 evidence classes, with the graph table's numbers.
pub const CLASS_UNSET: u8 = 0;
pub const CLASS_OBSERVED: u8 = 2;
pub const CLASS_INFERRED: u8 = 4;

/// Node kinds the model writes. Names follow the draft amendment and are provisional.
///
/// There is no kind for a person, an organisation or an intent, and no `device` kind: an
/// RF record never creates, selects or merges a device node (schema section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NodeKind {
    /// An enrolled sensor, or the onboard radio.
    Sensor = 1,
    /// A frequency band.
    Band = 2,
    /// One per-band, per-window aggregate.
    Observation = 3,
    /// A Remote ID sender, by the keyed hash of what it claimed. Never the claimed bytes.
    RemoteId = 4,
    /// A rule firing. An existing kind in ADR 0089.
    Detection = 5,
    /// A hypothesis. An existing kind in ADR 0089 (`explanation`).
    Explanation = 6,
    /// An operational alert (schema section 4).
    OperationalAlert = 7,
    /// Stands for what other writers hold. Used to load a table in tests.
    Other = 8,
}

impl NodeKind {
    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => NodeKind::Sensor,
            2 => NodeKind::Band,
            3 => NodeKind::Observation,
            4 => NodeKind::RemoteId,
            5 => NodeKind::Detection,
            6 => NodeKind::Explanation,
            7 => NodeKind::OperationalAlert,
            8 => NodeKind::Other,
            _ => return None,
        })
    }
}

/// Edge kinds the model writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EdgeKind {
    /// Observation, band or Remote ID sender → the sensor that received it. In the draft.
    ObservedBy = 1,
    /// Detection → an observation it fired on. In the draft.
    FiredOn = 2,
    /// Hypothesis → what it rests on. ADR 0089 D1 (`rests on`), always `Inferred`.
    RestsOn = 3,
    /// Operational alert → the sensor, and the observation where there is one.
    /// The draft gave an operational alert no edge, and a node lives only while an edge
    /// points at it, so the model counted one. Amendment A9 has it since (A9.2, A9.3).
    About = 4,
    /// Stands for what other writers hold.
    Other = 5,
}

impl EdgeKind {
    /// The evidence class an edge of this kind is written with (ADR 0089 D2). A hypothesis
    /// is `Inferred` whatever it rests on.
    pub const fn class(self) -> u8 {
        match self {
            EdgeKind::ObservedBy | EdgeKind::FiredOn | EdgeKind::About => CLASS_OBSERVED,
            EdgeKind::RestsOn => CLASS_INFERRED,
            EdgeKind::Other => CLASS_UNSET,
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => EdgeKind::ObservedBy,
            2 => EdgeKind::FiredOn,
            3 => EdgeKind::RestsOn,
            4 => EdgeKind::About,
            5 => EdgeKind::Other,
            _ => return None,
        })
    }
}

/// The graph table's mixing function (`mix3` in `os/neuro/neuro-core/src/graphtab.rs`).
fn mix3(k: u64, a: u64, b: u64) -> u64 {
    let mut h = (k.wrapping_add(1)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ a.wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ b.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 29;
    h = h.wrapping_mul(0xD6E8_FEB8_6659_FD93);
    h ^ (h >> 32)
}

/// Two different places out of `n` from one hash, as the graph table picks them.
fn two(h: u64, n: usize) -> (usize, usize) {
    let i1 = (h % n as u64) as usize;
    let i2 = ((h >> 32) % n as u64) as usize;
    (i1, if i2 != i1 { i2 } else { (i1 + 1) % n })
}

/// A node, named by its kind and a 64-bit id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeRef {
    pub kind: NodeKind,
    pub id: u64,
}

impl NodeRef {
    pub const fn sensor(sensor: u32) -> Self {
        NodeRef { kind: NodeKind::Sensor, id: sensor as u64 }
    }

    pub const fn band(band: u32) -> Self {
        NodeRef { kind: NodeKind::Band, id: band as u64 }
    }

    /// The aggregate one sensor made of one band in one window.
    pub fn observation(w: Window) -> Self {
        NodeRef { kind: NodeKind::Observation, id: mix3(w.sensor as u64, w.band as u64, w.window) }
    }

    /// A Remote ID sender. `key` is the keyed hash of what it claimed.
    pub const fn remote_id(key: u64) -> Self {
        NodeRef { kind: NodeKind::RemoteId, id: key }
    }

    pub const fn detection(id: u64) -> Self {
        NodeRef { kind: NodeKind::Detection, id }
    }

    pub const fn explanation(id: u64) -> Self {
        NodeRef { kind: NodeKind::Explanation, id }
    }

    /// One condition on one sensor since one time. `condition` is the schema's OP number.
    pub fn operational(sensor: u32, condition: u8, since_s: u32) -> Self {
        NodeRef { kind: NodeKind::OperationalAlert, id: mix3(sensor as u64, condition as u64, since_s as u64) }
    }

    pub const fn other(id: u64) -> Self {
        NodeRef { kind: NodeKind::Other, id }
    }

    fn hash(self) -> u64 {
        mix3(16 + self.kind as u64, self.id, 0)
    }
}

/// One graph write: an edge, and with it the two nodes it joins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Write {
    pub kind: EdgeKind,
    pub from: NodeRef,
    pub to: NodeRef,
}

/// Which aggregate: one sensor, one band, one window (its number, counted by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub sensor: u32,
    pub band: u32,
    pub window: u64,
}

/// What a hypothesis rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    Detection(u64),
    RemoteId(u64),
}

/// One RF record, reduced to what decides its cost in the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item<'a> {
    /// A routine per-band, per-window aggregate that nothing refers to.
    Aggregate(Window),
    /// A radio-environment change record: an aggregate worth keeping by itself.
    Change(Window),
    /// A Remote ID sender was heard. `key` is the keyed hash of what it claimed.
    RemoteId { sensor: u32, key: u64 },
    /// A rule fired on these aggregates. A detection that is still firing is the same
    /// `id` again with the new windows.
    Detection { id: u64, on: &'a [Window] },
    /// A correlator's candidate explanation.
    Hypothesis { id: u64, rests_on: &'a [Support] },
    /// A condition of the schema's closed list (OP-01 to OP-14), on a sensor, and for
    /// OP-12 on the aggregate that showed it.
    Operational { sensor: u32, condition: u8, since_s: u32, on: Option<Window> },
}

/// How routine aggregates are stored. The two differ only in what an aggregate that
/// nothing refers to costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Every aggregate is an observation node with an edge to its sensor.
    EveryWindow,
    /// An aggregate becomes a node only when a detection, a change record or an
    /// operational alert refers to it. Otherwise it refreshes one standing edge from its
    /// band to its sensor, whose count and last-seen time say how many windows were
    /// measured and how recently. This is A2.2 rule 5 (`answered` is written on use)
    /// applied to measurements.
    OnUse,
}

fn observed(w: Window) -> Write {
    Write { kind: EdgeKind::ObservedBy, from: NodeRef::observation(w), to: NodeRef::sensor(w.sensor) }
}

fn standing(w: Window) -> Write {
    Write { kind: EdgeKind::ObservedBy, from: NodeRef::band(w.band), to: NodeRef::sensor(w.sensor) }
}

/// The graph writes one record causes, in order. Returns how many there were.
///
/// Nothing here reads a claimed identifier, a position or a hardware address: an item
/// carries none.
pub fn plan(item: &Item<'_>, form: Form, mut sink: impl FnMut(Write)) -> usize {
    let mut n = 0usize;
    let mut put = |w: Write| {
        n += 1;
        sink(w);
    };
    match *item {
        Item::Aggregate(w) => match form {
            Form::EveryWindow => put(observed(w)),
            Form::OnUse => put(standing(w)),
        },
        Item::Change(w) => {
            if form == Form::OnUse {
                put(standing(w));
            }
            put(observed(w));
        }
        Item::RemoteId { sensor, key } => {
            put(Write { kind: EdgeKind::ObservedBy, from: NodeRef::remote_id(key), to: NodeRef::sensor(sensor) });
        }
        Item::Detection { id, on } => {
            for &w in on {
                put(observed(w));
                put(Write { kind: EdgeKind::FiredOn, from: NodeRef::detection(id), to: NodeRef::observation(w) });
            }
        }
        Item::Hypothesis { id, rests_on } => {
            for s in rests_on {
                let to = match *s {
                    Support::Detection(d) => NodeRef::detection(d),
                    Support::RemoteId(k) => NodeRef::remote_id(k),
                };
                put(Write { kind: EdgeKind::RestsOn, from: NodeRef::explanation(id), to });
            }
        }
        Item::Operational { sensor, condition, since_s, on } => {
            let alert = NodeRef::operational(sensor, condition, since_s);
            put(Write { kind: EdgeKind::About, from: alert, to: NodeRef::sensor(sensor) });
            if let Some(w) = on {
                put(observed(w));
                put(Write { kind: EdgeKind::About, from: alert, to: NodeRef::observation(w) });
            }
        }
    }
    n
}

/// The graph writes one record causes under ADR 0089 Amendment A9.3, in order. Returns how
/// many there were.
///
/// As [`plan`] with [`Form::OnUse`], except that **a detection is not a node** (A9.3 point
/// 2: it stays in the kernel, which joins it to the observations held here):
///
/// - A rule firing keeps the aggregates it fired on, each by its edge to its sensor, and
///   writes nothing else.
/// - What a hypothesis rests on is written only where it is in the graph. **One that rests
///   on detections alone causes no write here.** What holds it is
///   [`rests_on_observation`] (operator, 2027-01-02).
pub fn plan_a9(item: &Item<'_>, mut sink: impl FnMut(Write)) -> usize {
    let mut n = 0usize;
    plan(item, Form::OnUse, |w| {
        if w.from.kind != NodeKind::Detection && w.to.kind != NodeKind::Detection {
            n += 1;
            sink(w);
        }
    });
    n
}

/// The edge of a hypothesis to an aggregate that a detection it rests on fired on, in
/// place of the edge to the detection. Write it only for an aggregate the graph holds: a
/// guess must not bring in a measurement that was refused there.
pub fn rests_on_observation(hypothesis: u64, w: Window) -> Write {
    Write { kind: EdgeKind::RestsOn, from: NodeRef::explanation(hypothesis), to: NodeRef::observation(w) }
}

/// One node entry: 16 bytes, the graph table's layout.
#[derive(Debug, Clone, Copy)]
pub struct NodeSlot {
    id: u64,
    first_s: u32,
    refs: u16,
    by: u8,
    kind: u8,
}

impl NodeSlot {
    pub const EMPTY: NodeSlot = NodeSlot { id: 0, first_s: 0, refs: 0, by: 0, kind: 0 };
}

/// One edge entry: 16 bytes, the graph table's layout with the writer where it keeps a
/// port.
#[derive(Debug, Clone, Copy)]
pub struct EdgeSlot {
    last: u32,
    from: u16,
    to: u16,
    by: u16,
    first_h: u16,
    count: u16,
    kind: u8,
    class: u8,
}

impl EdgeSlot {
    pub const EMPTY: EdgeSlot = EdgeSlot { last: 0, from: 0, to: 0, by: 0, first_h: 0, count: 0, kind: 0, class: 0 };
}

/// What one writer may hold, or holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Quota {
    pub nodes: u16,
    pub edges: u16,
}

/// Why a write was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The writer is at its node quota.
    NodeQuota,
    /// Both candidate buckets of a new node are full.
    Bucket,
    /// The writer is at its edge quota and holds nothing in the edge's two sets.
    EdgeQuota,
}

/// What became of one write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A new edge was stored.
    Stored,
    /// The edge was there: its count and last-seen time were updated.
    Seen,
    /// Nothing was stored.
    Refused(Reason),
}

/// Totals since the ledger was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counters {
    pub nodes_created: u64,
    pub edges_created: u64,
    /// An edge pushed out of a full pair of sets.
    pub evictions: u64,
    /// ... while it was still inside the window.
    pub premature: u64,
    /// A writer at its edge quota replaced one of its own edges.
    pub quota_replacements: u64,
    pub edge_quota_drop: u64,
    pub node_quota_drop: u64,
    pub bucket_drop: u64,
}

/// What an edge in the ledger says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EdgeView {
    pub kind: EdgeKind,
    pub from: NodeRef,
    pub to: NodeRef,
    /// The writer it is charged to.
    pub by: u8,
    pub class: u8,
    /// Times it was written.
    pub count: u16,
    /// Last written, seconds.
    pub last_s: u32,
    /// First written, hours.
    pub first_h: u16,
}

/// Nodes and edges in storage the caller supplies, under Amendment A2's rules.
///
/// Every writer starts with a quota of nothing: [`set_quota`](Self::set_quota) first.
pub struct Ledger<'a> {
    nodes: &'a mut [NodeSlot],
    edges: &'a mut [EdgeSlot],
    quota: [Quota; OWNERS],
    held: [Quota; OWNERS],
    refused: [u32; OWNERS],
    node_count: u32,
    edge_count: u32,
    window_s: u32,
    c: Counters,
}

impl<'a> Ledger<'a> {
    /// An empty ledger over this storage. `None` unless both lengths are multiples of 8
    /// and at least 16, there are at most 65,536 nodes, and the window is not zero.
    pub fn new(nodes: &'a mut [NodeSlot], edges: &'a mut [EdgeSlot], window_s: u32) -> Option<Self> {
        let fits = |n: usize| n.is_multiple_of(WAYS) && n >= 2 * WAYS;
        if !fits(nodes.len()) || !fits(edges.len()) || nodes.len() > 65_536 || window_s == 0 {
            return None;
        }
        nodes.fill(NodeSlot::EMPTY);
        edges.fill(EdgeSlot::EMPTY);
        Some(Ledger {
            nodes,
            edges,
            quota: [Quota { nodes: 0, edges: 0 }; OWNERS],
            held: [Quota { nodes: 0, edges: 0 }; OWNERS],
            refused: [0; OWNERS],
            node_count: 0,
            edge_count: 0,
            window_s,
            c: Counters::default(),
        })
    }

    pub fn set_quota(&mut self, owner: u8, quota: Quota) {
        self.quota[owner as usize] = quota;
    }

    // ---- what is held -------------------------------------------------------------------
    pub fn nodes_held(&self) -> u32 {
        self.node_count
    }

    pub fn edges_held(&self) -> u32 {
        self.edge_count
    }

    /// What one writer holds now.
    pub fn held(&self, owner: u8) -> Quota {
        self.held[owner as usize]
    }

    /// Writes of this writer that were refused.
    pub fn refused(&self, owner: u8) -> u32 {
        self.refused[owner as usize]
    }

    pub fn counters(&self) -> Counters {
        self.c
    }

    pub fn has(&self, node: NodeRef) -> bool {
        self.node_find(node).is_some()
    }

    pub fn count_nodes(&self, kind: NodeKind) -> u32 {
        self.nodes.iter().filter(|n| n.kind == kind as u8).count() as u32
    }

    pub fn count_edges(&self, kind: EdgeKind) -> u32 {
        self.edges.iter().filter(|e| e.kind == kind as u8).count() as u32
    }

    /// Bytes the held entries take at 16 bytes each.
    pub fn bytes_held(&self) -> u64 {
        (self.node_count as u64 + self.edge_count as u64) * ENTRY_BYTES as u64
    }

    pub fn edges(&self) -> impl Iterator<Item = EdgeView> + '_ {
        self.edges.iter().filter_map(|e| {
            let node = |slot: u16| {
                let n = &self.nodes[slot as usize];
                NodeKind::from_u8(n.kind).map(|kind| NodeRef { kind, id: n.id })
            };
            Some(EdgeView {
                kind: EdgeKind::from_u8(e.kind)?,
                from: node(e.from)?,
                to: node(e.to)?,
                by: e.by as u8,
                class: e.class,
                count: e.count,
                last_s: e.last,
                first_h: e.first_h,
            })
        })
    }

    /// When a node was first written, seconds.
    pub fn first_seen(&self, node: NodeRef) -> Option<u32> {
        self.node_find(node).map(|s| self.nodes[s as usize].first_s)
    }

    // ---- nodes --------------------------------------------------------------------------
    fn buckets(&self, node: NodeRef) -> (usize, usize) {
        two(node.hash(), self.nodes.len() / WAYS)
    }

    fn node_find(&self, node: NodeRef) -> Option<u16> {
        let (b1, b2) = self.buckets(node);
        for b in [b1, b2] {
            let at = b * WAYS;
            let found = self.nodes[at..at + WAYS].iter().position(|n| n.kind == node.kind as u8 && n.id == node.id);
            if let Some(i) = found {
                return Some((at + i) as u16);
            }
        }
        None
    }

    fn bucket_len(&self, b: usize) -> usize {
        self.nodes[b * WAYS..(b + 1) * WAYS].iter().filter(|n| n.kind != 0).count()
    }

    fn has_room(&self, node: NodeRef) -> bool {
        let (b1, b2) = self.buckets(node);
        self.bucket_len(b1).min(self.bucket_len(b2)) < WAYS
    }

    /// The node's slot with one more reference. It is created, charged to `by`, when it
    /// is not there. `None` when both of its buckets are full.
    fn node_ref(&mut self, node: NodeRef, by: u8, ts: u32) -> Option<u16> {
        if let Some(s) = self.node_find(node) {
            let n = &mut self.nodes[s as usize];
            n.refs = n.refs.saturating_add(1);
            return Some(s);
        }
        let (b1, b2) = self.buckets(node);
        let b = if self.bucket_len(b1) <= self.bucket_len(b2) { b1 } else { b2 };
        let s = (b * WAYS..(b + 1) * WAYS).find(|&s| self.nodes[s].kind == 0)?;
        self.nodes[s] = NodeSlot { id: node.id, first_s: ts, refs: 1, by, kind: node.kind as u8 };
        self.node_count += 1;
        self.held[by as usize].nodes = self.held[by as usize].nodes.saturating_add(1);
        Some(s as u16)
    }

    fn node_unref(&mut self, slot: u16) {
        let n = &mut self.nodes[slot as usize];
        n.refs = n.refs.saturating_sub(1);
        if n.refs == 0 {
            let by = n.by as usize;
            *n = NodeSlot::EMPTY;
            self.node_count -= 1;
            self.held[by].nodes = self.held[by].nodes.saturating_sub(1);
        }
    }

    // ---- edges --------------------------------------------------------------------------
    fn set_len(&self, set: usize) -> usize {
        self.edges[set * WAYS..(set + 1) * WAYS].iter().take_while(|e| e.kind != 0).count()
    }

    fn edge_find(&self, kind: u8, from: u16, to: u16, sets: (usize, usize)) -> Option<usize> {
        for set in [sets.0, sets.1] {
            let at = set * WAYS;
            for (i, e) in self.edges[at..at + WAYS].iter().enumerate() {
                if e.kind == 0 {
                    break;
                }
                if e.kind == kind && e.from == from && e.to == to {
                    return Some(at + i);
                }
            }
        }
        None
    }

    /// Take the entry at `i` out of its set, keeping the order of the rest, and drop its
    /// references.
    fn edge_remove(&mut self, i: usize) {
        let e = self.edges[i];
        let end = (i / WAYS + 1) * WAYS;
        let mut j = i;
        while j + 1 < end && self.edges[j + 1].kind != 0 {
            self.edges[j] = self.edges[j + 1];
            j += 1;
        }
        self.edges[j] = EdgeSlot::EMPTY;
        self.edge_count -= 1;
        let by = e.by as usize % OWNERS;
        self.held[by].edges = self.held[by].edges.saturating_sub(1);
        self.node_unref(e.from);
        self.node_unref(e.to);
    }

    /// The least recently seen entry of the two sets that `pick` accepts; the earlier one
    /// on a tie.
    fn oldest(&self, sets: (usize, usize), pick: impl Fn(&EdgeSlot) -> bool) -> Option<usize> {
        let mut best: Option<usize> = None;
        for set in [sets.0, sets.1] {
            for i in set * WAYS..(set + 1) * WAYS {
                let e = &self.edges[i];
                if e.kind == 0 {
                    break;
                }
                if pick(e) && best.is_none_or(|b| e.last < self.edges[b].last) {
                    best = Some(i);
                }
            }
        }
        best
    }

    fn refuse(&mut self, owner: u8, why: Reason) -> Outcome {
        match why {
            Reason::NodeQuota => self.c.node_quota_drop += 1,
            Reason::Bucket => self.c.bucket_drop += 1,
            Reason::EdgeQuota => self.c.edge_quota_drop += 1,
        }
        self.refused[owner as usize] = self.refused[owner as usize].saturating_add(1);
        Outcome::Refused(why)
    }

    /// Apply one write at `ts_s` seconds, charged to `owner`.
    pub fn write(&mut self, owner: u8, w: Write, ts_s: u32) -> Outcome {
        let kind = w.kind as u8;
        let sets = two(mix3(kind as u64, w.from.hash(), w.to.hash()), self.edges.len() / WAYS);
        if let (Some(f), Some(t)) = (self.node_find(w.from), self.node_find(w.to)) {
            if let Some(i) = self.edge_find(kind, f, t, sets) {
                if ts_s.saturating_sub(self.edges[i].last) < self.window_s {
                    let e = &mut self.edges[i];
                    e.last = ts_s;
                    e.count = e.count.saturating_add(1);
                    return Outcome::Seen;
                }
                // Not seen for a window: it counts as gone, and may take its nodes with it.
                self.edge_remove(i);
            }
        }
        let o = owner as usize;
        let new_from = self.node_find(w.from).is_none();
        // an edge from a node to itself needs one place, not two
        let new_to = w.to != w.from && self.node_find(w.to).is_none();
        let needed = u16::from(new_from) + u16::from(new_to);
        if needed > 0 && self.held[o].nodes.saturating_add(needed) > self.quota[o].nodes {
            return self.refuse(owner, Reason::NodeQuota);
        }
        if (new_from && !self.has_room(w.from)) || (new_to && !self.has_room(w.to)) {
            return self.refuse(owner, Reason::Bucket);
        }
        let mut own = None;
        if self.held[o].edges >= self.quota[o].edges {
            own = self.oldest(sets, |e| e.by == owner as u16);
            if own.is_none() {
                return self.refuse(owner, Reason::EdgeQuota);
            }
        }
        // Both nodes are taken hold of before any edge goes. An edge that makes room may
        // be the last one at a node this write needs: the node would go with it, and come
        // back with a new first-seen time, charged to this writer whatever its quota. And
        // a write that finds no place for a node must not have cost anyone an edge.
        let Some(from) = self.node_ref(w.from, owner, ts_s) else {
            return self.refuse(owner, Reason::Bucket);
        };
        let Some(to) = self.node_ref(w.to, owner, ts_s) else {
            // Both nodes were new and wanted the last place of one bucket.
            self.node_unref(from);
            return self.refuse(owner, Reason::Bucket);
        };
        self.c.nodes_created += needed as u64;
        if let Some(i) = own {
            self.edge_remove(i);
            self.c.quota_replacements += 1;
        }
        let mut set = if self.set_len(sets.0) <= self.set_len(sets.1) { sets.0 } else { sets.1 };
        if self.set_len(set) >= WAYS {
            if let Some(v) = self.oldest(sets, |_| true) {
                set = v / WAYS;
                self.c.evictions += 1;
                if ts_s.saturating_sub(self.edges[v].last) < self.window_s {
                    self.c.premature += 1;
                }
                self.edge_remove(v);
            }
        }
        let at = set * WAYS + self.set_len(set);
        self.edges[at] = EdgeSlot {
            last: ts_s,
            from,
            to,
            by: owner as u16,
            first_h: (ts_s / 3600) as u16,
            count: 1,
            kind,
            class: w.kind.class(),
        };
        self.edge_count += 1;
        self.held[o].edges = self.held[o].edges.saturating_add(1);
        self.c.edges_created += 1;
        Outcome::Stored
    }

    /// Remove every edge not seen for a window, and the nodes that leaves without an edge.
    pub fn sweep(&mut self, now_s: u32) {
        for set in 0..self.edges.len() / WAYS {
            let mut i = set * WAYS;
            while i < (set + 1) * WAYS && self.edges[i].kind != 0 {
                if now_s.saturating_sub(self.edges[i].last) >= self.window_s {
                    self.edge_remove(i);
                } else {
                    i += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod a9_scenes;

#[cfg(test)]
mod tests {
    use super::*;

    const S: u8 = 1; // the writer the sensor's records are charged to

    fn storage(nodes: usize, edges: usize) -> (Vec<NodeSlot>, Vec<EdgeSlot>) {
        (vec![NodeSlot::EMPTY; nodes], vec![EdgeSlot::EMPTY; edges])
    }

    fn win(band: u32, window: u64) -> Window {
        Window { sensor: 7, band, window }
    }

    fn writes(item: &Item<'_>, form: Form) -> Vec<Write> {
        let mut out = Vec::new();
        let n = plan(item, form, |w| out.push(w));
        assert_eq!(n, out.len());
        out
    }

    fn apply(l: &mut Ledger<'_>, owner: u8, item: &Item<'_>, form: Form, ts: u32) -> Vec<Outcome> {
        writes(item, form).into_iter().map(|w| l.write(owner, w, ts)).collect()
    }

    #[test]
    fn an_entry_is_sixteen_bytes() {
        assert_eq!(core::mem::size_of::<NodeSlot>(), ENTRY_BYTES);
        assert_eq!(core::mem::size_of::<EdgeSlot>(), ENTRY_BYTES);
    }

    #[test]
    fn storage_of_the_wrong_shape_is_not_taken() {
        let (mut n, mut e) = storage(64, 64);
        assert!(Ledger::new(&mut n, &mut e, 10).is_some());
        assert!(Ledger::new(&mut n, &mut e, 0).is_none(), "no window");
        assert!(Ledger::new(&mut n[..60], &mut e, 10).is_none(), "not whole buckets");
        assert!(Ledger::new(&mut n, &mut e[..8], 10).is_none(), "one set only");
        let (mut big, mut e2) = storage(65_544, 64);
        assert!(Ledger::new(&mut big, &mut e2, 10).is_none(), "a slot number would not fit 16 bits");
    }

    #[test]
    fn a_writer_with_no_quota_stores_nothing() {
        let (mut n, mut e) = storage(64, 64);
        let mut l = Ledger::new(&mut n, &mut e, 100).unwrap();
        let got = apply(&mut l, S, &Item::Aggregate(win(1, 0)), Form::EveryWindow, 5);
        assert_eq!(got, [Outcome::Refused(Reason::NodeQuota)]);
        assert_eq!((l.nodes_held(), l.edges_held(), l.refused(S)), (0, 0, 1));
    }

    #[test]
    fn every_window_costs_a_node_and_an_edge_each_time() {
        let (mut n, mut e) = storage(1024, 1024);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 500, edges: 500 });
        for w in 0..100u64 {
            assert_eq!(apply(&mut l, S, &Item::Aggregate(win(1, w)), Form::EveryWindow, w as u32), [Outcome::Stored]);
        }
        // 100 observations and the sensor.
        assert_eq!((l.nodes_held(), l.edges_held()), (101, 100));
        assert_eq!((l.count_nodes(NodeKind::Observation), l.count_nodes(NodeKind::Sensor), l.count_nodes(NodeKind::Band)), (100, 1, 0));
        assert_eq!(l.bytes_held(), 201 * 16);
    }

    #[test]
    fn on_use_a_routine_aggregate_only_refreshes_one_standing_edge() {
        let (mut n, mut e) = storage(1024, 1024);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 500, edges: 500 });
        for w in 0..100u64 {
            let got = apply(&mut l, S, &Item::Aggregate(win(1, w)), Form::OnUse, w as u32);
            assert_eq!(got, [if w == 0 { Outcome::Stored } else { Outcome::Seen }]);
        }
        // The band and the sensor, whatever the number of windows.
        assert_eq!((l.nodes_held(), l.edges_held()), (2, 1));
        let edge = l.edges().next().unwrap();
        assert_eq!((edge.kind, edge.from, edge.to), (EdgeKind::ObservedBy, NodeRef::band(1), NodeRef::sensor(7)));
        assert_eq!((edge.count, edge.last_s, edge.first_h, edge.by, edge.class), (100, 99, 0, S, CLASS_OBSERVED));
        assert_eq!(l.first_seen(NodeRef::band(1)), Some(0));
    }

    #[test]
    fn on_use_an_aggregate_becomes_a_node_when_a_detection_fires_on_it() {
        let (mut n, mut e) = storage(1024, 1024);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 500, edges: 500 });
        for w in 0..10u64 {
            apply(&mut l, S, &Item::Aggregate(win(1, w)), Form::OnUse, w as u32);
        }
        assert_eq!(l.count_nodes(NodeKind::Observation), 0);
        let on = [win(1, 3), win(1, 4)];
        let got = apply(&mut l, S, &Item::Detection { id: 55, on: &on }, Form::OnUse, 10);
        assert_eq!(got, [Outcome::Stored; 4]);
        assert_eq!((l.count_nodes(NodeKind::Observation), l.count_nodes(NodeKind::Detection)), (2, 1));
        assert_eq!((l.count_edges(EdgeKind::FiredOn), l.count_edges(EdgeKind::ObservedBy)), (2, 3));
        // The detection still firing on the next window: one more node and two more edges.
        let more = [win(1, 4), win(1, 5)];
        let got = apply(&mut l, S, &Item::Detection { id: 55, on: &more }, Form::OnUse, 11);
        assert_eq!(got, [Outcome::Seen, Outcome::Seen, Outcome::Stored, Outcome::Stored]);
        assert_eq!((l.nodes_held(), l.edges_held()), (2 + 3 + 1, 1 + 3 + 3));
    }

    #[test]
    fn the_two_forms_cost_the_same_for_what_is_referred_to() {
        let on = [win(2, 9)];
        let det = Item::Detection { id: 1, on: &on };
        assert_eq!(writes(&det, Form::EveryWindow), writes(&det, Form::OnUse));
        let change = Item::Change(win(2, 9));
        assert_eq!(writes(&change, Form::EveryWindow).len() + 1, writes(&change, Form::OnUse).len());
        assert_eq!(writes(&change, Form::EveryWindow), [observed(win(2, 9))]);
    }

    #[test]
    fn under_a9_a_detection_keeps_its_aggregates_and_is_no_node() {
        let a9 = |item: &Item<'_>| {
            let mut out = Vec::new();
            assert_eq!(plan_a9(item, |w| out.push(w)), out.len());
            out
        };
        let on = [win(1, 3), win(1, 4)];
        assert_eq!(a9(&Item::Detection { id: 5, on: &on }), [observed(on[0]), observed(on[1])]);
        // What a hypothesis rests on is written where it is in the graph, and only there.
        let sender = Write { kind: EdgeKind::RestsOn, from: NodeRef::explanation(4), to: NodeRef::remote_id(9) };
        assert_eq!(a9(&Item::Hypothesis { id: 4, rests_on: &[Support::Detection(5), Support::RemoteId(9)] }), [sender]);
        assert_eq!(a9(&Item::Hypothesis { id: 4, rests_on: &[Support::Detection(5)] }), []);
        let held = rests_on_observation(4, on[0]);
        assert_eq!((held.kind.class(), held.from, held.to), (CLASS_INFERRED, NodeRef::explanation(4), NodeRef::observation(on[0])));
        // Every other record costs what it did.
        for item in [
            Item::Aggregate(win(1, 0)),
            Item::Change(win(1, 0)),
            Item::RemoteId { sensor: 7, key: 1 },
            Item::Operational { sensor: 7, condition: 12, since_s: 1, on: Some(win(1, 0)) },
        ] {
            assert_eq!(a9(&item), writes(&item, Form::OnUse), "{item:?}");
        }
    }

    #[test]
    fn a_hypothesis_is_written_inferred_and_nothing_else_is() {
        let (mut n, mut e) = storage(256, 256);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 100, edges: 100 });
        let on = [win(1, 0)];
        apply(&mut l, S, &Item::Detection { id: 9, on: &on }, Form::OnUse, 1);
        apply(&mut l, S, &Item::RemoteId { sensor: 7, key: 0xABCD }, Form::OnUse, 1);
        apply(&mut l, S, &Item::Operational { sensor: 7, condition: 12, since_s: 1, on: Some(win(1, 0)) }, Form::OnUse, 1);
        let rests = [Support::Detection(9), Support::RemoteId(0xABCD)];
        assert_eq!(apply(&mut l, S, &Item::Hypothesis { id: 4, rests_on: &rests }, Form::OnUse, 2), [Outcome::Stored; 2]);
        for edge in l.edges() {
            let inferred = edge.class == CLASS_INFERRED;
            assert_eq!(inferred, edge.kind == EdgeKind::RestsOn, "{edge:?}");
            assert_eq!(inferred, edge.from.kind == NodeKind::Explanation, "{edge:?}");
        }
        // The hypothesis added one node: what it rests on was there.
        assert_eq!(l.count_nodes(NodeKind::Explanation), 1);
        assert_eq!((l.count_nodes(NodeKind::Detection), l.count_nodes(NodeKind::RemoteId)), (1, 1));
    }

    #[test]
    fn an_operational_alert_points_at_its_sensor_and_at_the_aggregate_that_showed_it() {
        let alone = Item::Operational { sensor: 7, condition: 4, since_s: 100, on: None };
        let alert = NodeRef::operational(7, 4, 100);
        assert_eq!(writes(&alone, Form::OnUse), [Write { kind: EdgeKind::About, from: alert, to: NodeRef::sensor(7) }]);
        let shown = Item::Operational { sensor: 7, condition: 12, since_s: 100, on: Some(win(3, 8)) };
        let got = writes(&shown, Form::OnUse);
        assert_eq!(got.len(), 3);
        assert_eq!(got[2].to, NodeRef::observation(win(3, 8)));
        // The same condition since the same time is the same alert; a later one is another.
        assert_eq!(NodeRef::operational(7, 4, 100), alert);
        assert_ne!(NodeRef::operational(7, 4, 101), alert);
        assert_ne!(NodeRef::operational(7, 5, 100), alert);
    }

    #[test]
    fn a_node_at_quota_is_refused_and_the_edge_with_it() {
        let (mut n, mut e) = storage(1024, 1024);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 11, edges: 500 });
        let mut stored = 0;
        for w in 0..50u64 {
            if apply(&mut l, S, &Item::Aggregate(win(1, w)), Form::EveryWindow, w as u32) == [Outcome::Stored] {
                stored += 1;
            }
        }
        // The sensor and ten observations.
        assert_eq!((stored, l.held(S), l.refused(S)), (10, Quota { nodes: 11, edges: 10 }, 40));
        assert_eq!(l.counters().node_quota_drop, 40);
        // What was held is still written to.
        assert_eq!(apply(&mut l, S, &Item::Aggregate(win(1, 3)), Form::EveryWindow, 60), [Outcome::Seen]);
    }

    #[test]
    fn a_writer_at_its_edge_quota_replaces_only_its_own_or_is_dropped() {
        // Two sets only, so every edge shares them and "its own in reach" is always true.
        let (mut n, mut e) = storage(1024, 16);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 500, edges: 4 });
        l.set_quota(2, Quota { nodes: 500, edges: 4 });
        for i in 0..4u64 {
            let w = Write { kind: EdgeKind::Other, from: NodeRef::other(1000 + i), to: NodeRef::other(1) };
            assert_eq!(l.write(2, w, i as u32), Outcome::Stored);
        }
        for w in 0..10u64 {
            apply(&mut l, S, &Item::Aggregate(win(1, w)), Form::EveryWindow, 10 + w as u32);
        }
        assert_eq!((l.held(S).edges, l.held(2).edges, l.counters().quota_replacements), (4, 4, 6));
        // The four newest of its own are the ones kept, and the other writer lost nothing.
        for w in 0..10u64 {
            assert_eq!(l.has(NodeRef::observation(win(1, w))), w >= 6, "window {w}");
        }
        assert_eq!((l.counters().evictions, l.counters().edge_quota_drop), (0, 0));
        // A writer at quota with nothing of its own in reach is dropped: quota 0 holds nothing.
        l.set_quota(3, Quota { nodes: 500, edges: 0 });
        let w = Write { kind: EdgeKind::Other, from: NodeRef::other(1), to: NodeRef::other(1000) };
        assert_eq!(l.write(3, w, 30), Outcome::Refused(Reason::EdgeQuota));
        assert_eq!(l.held(3), Quota::default());
    }

    #[test]
    fn a_full_pair_of_sets_gives_up_its_least_recent_entry() {
        let (mut n, mut e) = storage(1024, 16);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 500, edges: 500 });
        for w in 0..16u64 {
            apply(&mut l, S, &Item::Aggregate(win(1, w)), Form::EveryWindow, w as u32);
        }
        // Window 0 is written again, so window 1 is now the least recent.
        apply(&mut l, S, &Item::Aggregate(win(1, 0)), Form::EveryWindow, 20);
        assert_eq!(apply(&mut l, S, &Item::Aggregate(win(1, 99)), Form::EveryWindow, 21), [Outcome::Stored]);
        assert!(l.has(NodeRef::observation(win(1, 0))) && !l.has(NodeRef::observation(win(1, 1))));
        assert_eq!((l.edges_held(), l.counters().evictions, l.counters().premature), (16, 1, 1));
        assert_eq!(l.held(S), Quota { nodes: 17, edges: 16 });
    }

    #[test]
    fn what_is_not_seen_for_a_window_goes_and_its_nodes_with_it() {
        let (mut n, mut e) = storage(1024, 1024);
        let mut l = Ledger::new(&mut n, &mut e, 100).unwrap();
        l.set_quota(S, Quota { nodes: 500, edges: 500 });
        apply(&mut l, S, &Item::Aggregate(win(1, 0)), Form::EveryWindow, 0);
        apply(&mut l, S, &Item::Aggregate(win(1, 1)), Form::EveryWindow, 50);
        l.sweep(99);
        assert_eq!((l.nodes_held(), l.edges_held()), (3, 2));
        l.sweep(100);
        // The first observation is gone; the sensor stays, held by the second.
        assert_eq!((l.nodes_held(), l.edges_held(), l.held(S)), (2, 1, Quota { nodes: 2, edges: 1 }));
        l.sweep(150);
        assert_eq!((l.nodes_held(), l.edges_held(), l.held(S)), (0, 0, Quota::default()));
        // Seen again after a window without a sweep: it is a new entry, not a count of two.
        apply(&mut l, S, &Item::Aggregate(win(1, 2)), Form::EveryWindow, 200);
        assert_eq!(apply(&mut l, S, &Item::Aggregate(win(1, 2)), Form::EveryWindow, 300), [Outcome::Stored]);
        assert_eq!(l.edges().next().unwrap().count, 1);
        assert_eq!(l.counters().edges_created, 4);
    }

    #[test]
    fn a_node_is_charged_to_the_writer_that_made_it_while_any_edge_holds_it() {
        let (mut n, mut e) = storage(1024, 1024);
        let mut l = Ledger::new(&mut n, &mut e, 100).unwrap();
        l.set_quota(S, Quota { nodes: 500, edges: 500 });
        l.set_quota(2, Quota { nodes: 500, edges: 500 });
        apply(&mut l, S, &Item::RemoteId { sensor: 7, key: 42 }, Form::OnUse, 0);
        // A correlator, charged to another writer, rests a hypothesis on that sender.
        let rests = [Support::RemoteId(42)];
        apply(&mut l, 2, &Item::Hypothesis { id: 1, rests_on: &rests }, Form::OnUse, 90);
        l.sweep(120);
        // The sensor's own edge is gone, the sender is kept alive by the hypothesis, and the
        // sensor's writer is still charged for it.
        assert!(l.has(NodeRef::remote_id(42)) && !l.has(NodeRef::sensor(7)));
        assert_eq!((l.held(S), l.held(2)), (Quota { nodes: 1, edges: 0 }, Quota { nodes: 1, edges: 1 }));
    }

    #[test]
    fn a_node_with_no_place_in_its_two_buckets_is_refused() {
        // Two buckets: sixteen places.
        let (mut n, mut e) = storage(16, 1024);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 500, edges: 500 });
        let mut refused = 0;
        for w in 0..40u64 {
            if apply(&mut l, S, &Item::Aggregate(win(1, w)), Form::EveryWindow, w as u32) == [Outcome::Refused(Reason::Bucket)] {
                refused += 1;
            }
        }
        assert_eq!((l.nodes_held(), refused, l.counters().bucket_drop), (16, 25, 25));
        assert_eq!(l.held(S), Quota { nodes: 16, edges: 15 });
    }

    #[test]
    fn no_item_can_name_a_device_or_a_person() {
        // Every node an item can write is one of the kinds below; there is no other.
        let on = [win(1, 0)];
        let rests = [Support::Detection(1), Support::RemoteId(2)];
        let items = [
            Item::Aggregate(win(1, 0)),
            Item::Change(win(1, 0)),
            Item::RemoteId { sensor: 7, key: 2 },
            Item::Detection { id: 1, on: &on },
            Item::Hypothesis { id: 3, rests_on: &rests },
            Item::Operational { sensor: 7, condition: 1, since_s: 0, on: Some(win(1, 0)) },
        ];
        for item in &items {
            for form in [Form::EveryWindow, Form::OnUse] {
                for w in writes(item, form) {
                    for node in [w.from, w.to] {
                        assert!(node.kind != NodeKind::Other, "{w:?}");
                    }
                    assert!(w.kind != EdgeKind::Other, "{w:?}");
                }
            }
        }
    }

    /// An edge between two nodes that stand for what others hold.
    fn other(from: u64, to: u64) -> Write {
        Write { kind: EdgeKind::Other, from: NodeRef::other(from), to: NodeRef::other(to) }
    }

    #[test]
    fn making_room_does_not_lose_a_node_the_write_needs() {
        // two sets, so every edge is in reach of every write
        let (mut n, mut e) = storage(64, 16);
        let mut l = Ledger::new(&mut n, &mut e, 1_000).unwrap();
        l.set_quota(S, Quota { nodes: 64, edges: 64 });
        l.set_quota(2, Quota { nodes: 0, edges: 64 });
        for i in 0..16 {
            assert_eq!(l.write(S, other(i, 100), i as u32), Outcome::Stored);
        }
        // Writer 2 may bring no node. Both ends of its edge are there, and the edge that
        // goes to make room is the only one at the first.
        assert_eq!(l.write(2, other(0, 1), 50), Outcome::Stored);
        assert_eq!((l.held(S).nodes, l.held(2)), (17, Quota { nodes: 0, edges: 1 }));
        assert_eq!((l.first_seen(NodeRef::other(0)), l.counters().nodes_created, l.counters().evictions), (Some(0), 17, 1));
    }

    #[test]
    fn a_write_that_finds_no_place_costs_nobody_an_edge() {
        let (mut n, mut e) = storage(16, 16);
        let mut l = Ledger::new(&mut n, &mut e, 1_000).unwrap();
        l.set_quota(S, Quota { nodes: 64, edges: 64 });
        l.set_quota(2, Quota { nodes: 64, edges: 64 });
        // 16 edges over 15 nodes; the oldest edge is not the last one at either end
        let star = (0..14).map(|i| other(i, 14));
        for (t, w) in [other(0, 1), other(1, 0)].into_iter().chain(star).enumerate() {
            assert_eq!(l.write(S, w, t as u32), Outcome::Stored);
        }
        // one place is left and two nodes are new
        assert_eq!(l.write(2, other(50, 51), 50), Outcome::Refused(Reason::Bucket));
        assert_eq!((l.nodes_held(), l.edges_held(), l.held(S), l.held(2)), (15, 16, Quota { nodes: 15, edges: 16 }, Quota::default()));
        assert_eq!((l.counters().evictions, l.counters().nodes_created, l.refused(2)), (0, 15, 1));
    }

    #[test]
    fn an_edge_from_a_node_to_itself_needs_one_place() {
        let (mut n, mut e) = storage(64, 64);
        let mut l = Ledger::new(&mut n, &mut e, 1_000).unwrap();
        l.set_quota(S, Quota { nodes: 1, edges: 4 });
        assert_eq!(l.write(S, other(5, 5), 0), Outcome::Stored);
        assert_eq!((l.nodes_held(), l.held(S), l.counters().nodes_created), (1, Quota { nodes: 1, edges: 1 }, 1));
        l.sweep(1_000);
        assert_eq!((l.nodes_held(), l.edges_held()), (0, 0));
    }

    #[test]
    fn every_kind_is_stored_and_read_back_as_itself() {
        use {EdgeKind as E, NodeKind as N};
        for kind in [N::Sensor, N::Band, N::Observation, N::RemoteId, N::Detection, N::Explanation, N::OperationalAlert, N::Other] {
            assert_eq!(NodeKind::from_u8(kind as u8), Some(kind));
        }
        for kind in [E::ObservedBy, E::FiredOn, E::RestsOn, E::About, E::Other] {
            assert_eq!(EdgeKind::from_u8(kind as u8), Some(kind));
        }
        assert_eq!((NodeKind::from_u8(0), NodeKind::from_u8(9), EdgeKind::from_u8(0), EdgeKind::from_u8(6)), (None, None, None, None));
    }

    #[test]
    fn a_table_says_when_a_node_and_an_edge_first_came() {
        let (mut n, mut e) = storage(64, 16);
        let mut l = Ledger::new(&mut n, &mut e, 10_000).unwrap();
        l.set_quota(S, Quota { nodes: 64, edges: 64 });
        l.write(S, other(1, 2), 7_199);
        l.write(S, other(1, 3), 7_200);
        assert_eq!([1, 2, 3, 4].map(|id| l.first_seen(NodeRef::other(id))), [Some(7_199), Some(7_199), Some(7_200), None]);
        let mut hours: Vec<_> = l.edges().map(|e| (e.to.id, e.first_h)).collect();
        hours.sort_unstable();
        assert_eq!(hours, [(2, 1), (3, 2)]);
    }

    #[test]
    fn an_edge_given_up_a_whole_window_after_it_was_seen_was_not_given_up_early() {
        for (at, premature) in [(99, 1), (100, 0)] {
            let (mut n, mut e) = storage(64, 16);
            let mut l = Ledger::new(&mut n, &mut e, 100).unwrap();
            l.set_quota(S, Quota { nodes: 64, edges: 64 });
            for i in 0..16 {
                l.write(S, other(i, 100), 0);
            }
            assert_eq!(l.write(S, other(50, 100), at), Outcome::Stored);
            assert_eq!((l.counters().evictions, l.counters().premature), (1, premature));
        }
    }

    #[test]
    fn a_write_refused_for_want_of_an_edge_is_counted() {
        let (mut n, mut e) = storage(64, 16);
        let mut l = Ledger::new(&mut n, &mut e, 100).unwrap();
        l.set_quota(S, Quota { nodes: 64, edges: 0 });
        for tries in 1..=3 {
            assert_eq!(l.write(S, other(1, 2), 0), Outcome::Refused(Reason::EdgeQuota));
            assert_eq!((l.counters().edge_quota_drop, l.refused(S)), (tries, tries as u32));
        }
    }

    #[test]
    fn a_crowded_table_agrees_with_a_second_account_after_every_write() {
        use std::collections::BTreeMap;
        let (mut n, mut e) = storage(1_024, 64);
        let mut l = Ledger::new(&mut n, &mut e, 200).unwrap();
        l.set_quota(S, Quota { nodes: 1_000, edges: 1_000 });
        // what each pair was last written with: when, and how often in a row
        let mut account: BTreeMap<(u64, u64), (u32, u16)> = BTreeMap::new();
        let (mut x, mut seen) = (7u64, 0);
        for ts in 0..4_000u32 {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let pair = ((x >> 33) % 12, 100 + (x >> 40) % 12);
            let held = l.edges().any(|e| (e.from.id, e.to.id) == pair && ts - e.last_s < 200);
            let outcome = l.write(S, other(pair.0, pair.1), ts);
            assert_eq!(outcome, if held { Outcome::Seen } else { Outcome::Stored }, "write {ts}");
            let entry = account.entry(pair).or_default();
            *entry = (ts, if held { entry.1 + 1 } else { 1 });
            seen += held as u32;
            if ts % 512 == 511 {
                l.sweep(ts);
                assert!(l.edges().all(|e| ts - e.last_s < 200));
            }
            let mut edges: Vec<_> = l.edges().map(|e| ((e.from.id, e.to.id), (e.last_s, e.count))).collect();
            assert!(edges.iter().all(|(pair, what)| account[pair] == *what), "write {ts}");
            let held = edges.len();
            edges.sort_unstable();
            edges.dedup_by_key(|e| e.0);
            assert_eq!((edges.len(), l.edges_held() as usize, l.held(S).edges as usize), (held, held, held), "write {ts}");
        }
        assert!(seen > 500 && l.counters().evictions > 500, "{seen} {:?}", l.counters());
    }
}
