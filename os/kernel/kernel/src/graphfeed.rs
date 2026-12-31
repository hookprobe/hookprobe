// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D4 / KN-6 step 2 (feature `graphsrv`): the evidence graph's feed. It turns the frames that cross the
//! Wi-Fi boundary into `el0-graph` events (`graphhost::events`).
//!
//! The rules are the ones A2 was measured with (Neuro's `graph_budget3.py`, confirmed on #2664):
//! - **asked**: a DNS query (UDP 53) a device sends, one event per query. The name is its registered domain.
//! - **connected**: a TCP SYN without ACK, or the first packet of a UDP flow (device, source, destination, ports) and
//!   again after 120 s of silence. Broadcast and multicast are left out, and UDP to port 53 is `asked` only.
//! - **answered**: a reply's A/AAAA records go into a bounded memory, (device, address) -> name, for 24 h. When that
//!   device connects to the address the name is joined to the connection, **after** the connection's event (A2.2,
//!   written on use). Since graph format 0.4 (ADR 0089 D2) the feed says which of two things happened:
//!   - **said** (`EV_NAME_SAID`, stored Observed): the connection named its server itself. Read from the server name
//!     of a TLS ClientHello a device sends to TCP 443, when that name is in the hello's first segment, and (with the
//!     bench `quictap`) of a QUIC Initial's ClientHello to UDP 443, once `quictap` has opened and assembled it.
//!   - **joined** (`EV_NAME_JOINED`, stored Inferred): the name comes from the answer memory only. A join for TCP or
//!     UDP 443 waits up to 3 s for the hello; a hello cancels it (the said name stands alone, whether or not it is
//!     the same). A hello that comes first leaves a mark for 3 s, so the connection's join is not sent after it.
//!     And from the `Host` header of a plain HTTP request a device sends to TCP 80, in the request's first segment
//!     (a name only: an address literal is not a name).
//!     The same name from the same source port within 3 s is not sent again (`said_again`): a hello sent again,
//!     the next request of a kept-alive connection.
//!   Without `quictap` a QUIC connection is joined.
//!
//! What the boundary holds:
//! - **Ids only.** A name or an address leaves here as SipHash-2-4 of itself under the boot key (`srckey`). The table is
//!   volatile, so the ids only have to be stable for one boot.
//! - **Observe only** (ADR 0023, C9). Nothing here returns a decision to the caller, and a frame is never held for it.
//! - **Bounded.** Fixed tables; what does not fit is dropped and counted. After a failed delivery the feed stays quiet
//!   for a minute, so a server that keeps failing cannot take an excursion's budget out of every batch.
//!
//! A device slot is reused only after its device was silent for longer than the graph's window and a sweep has run since:
//! by then no edge of the old device is left to be read as the new one's.

use core::fmt::Write as _;
use neuro_core::graphsrv as gs;
use neuro_core::graphtab::Kind;
use neuro_core::peerkey::Ip;

const DEVS: usize = neuro_core::graphtab::DEVS;
/// A2's answer memory: 4,096 entries in sets of 4; a full set loses its oldest.
const ANS_N: usize = 4096;
const ANS_WAYS: usize = 4;
const ANS_TTL_S: u32 = 86_400;
const UDP_N: usize = 1024;
const UDP_WAYS: usize = 4;
const UDP_IDLE_S: u32 = 120;
/// Events held before a delivery (the beat delivers fewer).
const BATCH: usize = 64;
const SWEEP_S: u32 = 3600;
/// The graph's window (7 days) and one sweep more.
const SLOT_IDLE_S: u32 = 7 * 86_400 + SWEEP_S;
const HOLD_S: u32 = 60;
/// With every slot taken, a device that did this little and has been silent this long gives its slot to a new one. An
/// address that changes at each join (a phone's private address, or somebody who makes them up) leaves such slots, and
/// 256 of them would keep new devices out for the whole window. Not measured in a home.
const FEW: u16 = 8;
const FEW_IDLE_S: u32 = 600;
/// Joins for TCP 443 that wait for the connection's own name, and for how long.
const PEND_N: usize = 64;
const PEND_S: u32 = 3;
/// `neuro_dp`'s name buffer (255 octets, a replaced byte takes three).
const NAME: usize = 3 * 255;
/// The id-to-name record (ADR 0089 A2.1, KN-6): 2,048 registered domains of 64 bytes, 128 KiB. The graph server
/// holds ids; this is where Mission Control gets a name for one.
const NAMES_N: usize = 2048;
/// DNS questions whose answer may still come, and for how long.
const OPEN_N: usize = 256;
const OPEN_WAYS: usize = 4;
const OPEN_S: u32 = 10;
const NAMES_WAYS: usize = 8;
const NAME_KEEP: usize = 51;
/// One name: its id, when the feed last made it, and the registered domain (`cut`: it was longer than `NAME_KEEP`).
/// The name is a label for Mission Control: it has no class and no confidence, those are the edge's.
#[derive(Clone, Copy)]
#[repr(C)]
struct NameRec {
    id: u64, // 0 = free
    ts: u32,
    len: u8, // bit 7 = cut; bit 6 = two names made this id, so none is shown
    name: [u8; NAME_KEEP],
}
const _: () = assert!(core::mem::size_of::<NameRec>() == 64);

#[derive(Clone, Copy)]
struct Ans {
    key: u64, // 0 = free
    name: u64,
    ts: u32,
    slot: u8,
}
/// A join that waits for the hello of its connection.
#[derive(Clone, Copy)]
struct Pend {
    key: u64, // 0 = free
    slot: u8,
    addr: u64,
    name: u64,
    ts: u32,
    /// A mark: this connection said its name already; no join for it.
    said: bool,
    /// Of a mark: the source port of the connection that said `name` (0 = not known, QUIC).
    port: u16,
}
#[derive(Clone, Copy)]
struct Flow {
    key: u64, // 0 = free
    ts: u32,
    slot: u8,
}

/// Counted, for `/api/graph`.
#[derive(Clone, Copy, Default)]
pub struct Counts {
    pub asked: u64,
    pub answered: u64,
    /// A name the connection said itself (sent as `EV_NAME_SAID`).
    pub said: u64,
    /// A name from the answer memory only (sent as `EV_NAME_JOINED`).
    pub joined: u64,
    /// A said name whose waiting join had the same name / another name.
    pub said_same: u64,
    pub said_other: u64,
    /// A ClientHello to TCP 443 whose server name was not read (none, or not in the first segment).
    pub hello_unread: u64,
    /// A waiting join sent early (or a mark dropped) because 64 entries were taken.
    pub pend_full: u64,
    /// A name that found its set of the id-to-name record full: it took the place of the set's least recent name,
    /// which is no longer held. 256 sets of 8, so this can start before all 2,048 places are taken.
    pub names_full: u64,
    /// A second name with the id of a held one (the id is a hash). Neither is shown for that id from then on.
    pub names_clash: u64,
    /// Of `said`: from a QUIC Initial (bench `quictap`).
    pub said_quic: u64,
    /// Requests seen with a Host header (each is said, or counted `said_again`).
    pub said_http: u64,
    /// A name the same connection had said less than `PEND_S` before: not sent again.
    pub said_again: u64,
    pub tcp: u64,
    pub udp: u64,
    pub remembered: u64,
    /// An answer pushed out of the memory before its 24 h were over.
    pub answers_lost: u64,
    /// A reply nobody had asked for (`asked_for`): its addresses get no name.
    pub not_asked: u64,
    pub udp_evicted: u64,
    pub fragments: u64,
    /// Events of a device that got no slot (256 in use).
    pub no_slot: u64,
    /// Devices that gave their slot to a new one (`make_room`).
    pub gave_way: u64,
    pub delivered: u64,
    /// Events lost to a failed delivery or to the hold-off after one.
    pub dropped: u64,
}

struct Feed {
    macs: [[u8; 6]; DEVS],
    seen: [u32; DEVS],
    used: [bool; DEVS],
    /// Events of the device since it took its slot; `u16::MAX` = keeps it for the window: the sign-in list names it.
    did: [u16; DEVS],
    /// A new device found no slot since the last beat.
    full: bool,
    /// The slot found last: most frames in a row belong to one device.
    hint: usize,
    ans: [Ans; ANS_N],
    udp: [Flow; UDP_N],
    open: [(u64, u32); OPEN_N],
    pend: [Pend; PEND_N],
    batch: [u8; BATCH * gs::EV_SIZE],
    n: usize,
    swept: u32,
    hold_until: u32,
    c: Counts,
    /// Per device slot: (said_same, said_other), since the slot was taken. For the joined-confidence measurement
    /// (Neuro, #2664 2026-12-24): how often the join would have named the service the connection said.
    per: [(u32, u32); DEVS],
    names: [NameRec; NAMES_N],
}

const C0: Counts = Counts { asked: 0, answered: 0, said: 0, joined: 0, said_same: 0, said_other: 0, hello_unread: 0, pend_full: 0, names_full: 0, names_clash: 0, said_quic: 0, said_http: 0, said_again: 0, tcp: 0, udp: 0, remembered: 0, answers_lost: 0, not_asked: 0, udp_evicted: 0, fragments: 0, no_slot: 0, gave_way: 0, delivered: 0, dropped: 0 };
const NO_ANS: Ans = Ans { key: 0, name: 0, ts: 0, slot: 0 };
const NO_FLOW: Flow = Flow { key: 0, ts: 0, slot: 0 };
const NO_PEND: Pend = Pend { key: 0, slot: 0, addr: 0, name: 0, ts: 0, said: false, port: 0 };
const NO_NAME: NameRec = NameRec { id: 0, ts: 0, len: 0, name: [0; NAME_KEEP] };
// All zero: .bss, not in the image.
static mut FEED: Feed = Feed {
    macs: [[0; 6]; DEVS],
    seen: [0; DEVS],
    used: [false; DEVS],
    did: [0; DEVS],
    full: false,
    hint: 0,
    ans: [NO_ANS; ANS_N],
    udp: [NO_FLOW; UDP_N],
    open: [(0, 0); OPEN_N],
    pend: [NO_PEND; PEND_N],
    batch: [0; BATCH * gs::EV_SIZE],
    n: 0,
    swept: 0,
    hold_until: 0,
    c: C0,
    per: [(0, 0); DEVS],
    names: [NO_NAME; NAMES_N],
};

fn feed() -> &'static mut Feed {
    // SAFETY: as `graphhost` and `neuro`: one caller at a time, on the AP loop's core (or the QEMU self-test at boot).
    unsafe { &mut *core::ptr::addr_of_mut!(FEED) }
}

pub(crate) fn now_s() -> u32 {
    (crate::clock::ticks() / crate::clock::freq().max(1)) as u32
}

/// Does a TCP payload start an HTTP/1 request (a method and a space)? CONNECT is left out: it names a tunnel's end.
fn http_method(p: &[u8]) -> bool {
    [&b"GET "[..], b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH "].iter().any(|m| p.starts_with(m))
}

/// The Host header of an HTTP/1 request's first segment: lowercase, without a port, [a-z0-9.-] only, into `out`.
/// None if there is none in the segment, or it is an address literal, or holds anything else.
fn http_host(p: &[u8], out: &mut [u8; 255]) -> Option<usize> {
    let mut lines = p.split(|&b| b == b'\n').skip(1); // the request line first
    let v = lines.find_map(|l| {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        (l.len() > 5 && l[..5].eq_ignore_ascii_case(b"host:")).then(|| &l[5..])
    })?;
    let v = v.trim_ascii();
    let v = match v.iter().position(|&b| b == b':') {
        Some(i) => &v[..i],
        None => v,
    };
    if v.is_empty() || v.len() > out.len() || v.iter().all(|b| b.is_ascii_digit() || *b == b'.') {
        return None; // no name, or an IPv4 literal (an IPv6 one has '[' and fails below)
    }
    for (o, &b) in out.iter_mut().zip(v) {
        let b = b.to_ascii_lowercase();
        if !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
            return None;
        }
        *o = b;
    }
    Some(v.len())
}

/// A keyed id: `parts` after a tag byte. Never 0.
fn id(tag: u8, parts: &[&[u8]]) -> u64 {
    let mut b = [0u8; 1 + NAME];
    b[0] = tag;
    let mut n = 1;
    for p in parts {
        let k = p.len().min(b.len() - n);
        b[n..n + k].copy_from_slice(&p[..k]);
        n += k;
    }
    crate::srckey::fnv(&b[..n]).max(1)
}
fn ip_bytes(ip: &Ip) -> &[u8] {
    match ip {
        Ip::V4(a) => a,
        Ip::V6(a) => a,
    }
}
/// The whole address; IPv4 and IPv6 share one id space (the length keeps them apart).
pub(crate) fn addr_id(ip: &Ip) -> u64 {
    id(b'a', &[ip_bytes(ip)])
}
fn ans_key(slot: usize, addr: u64) -> u64 {
    id(b'm', &[&[slot as u8], &addr.to_le_bytes()])
}
fn group(ip: &Ip) -> bool {
    match ip {
        Ip::V4(a) => a[0] >= 224 && a[0] < 240 || *a == [255; 4],
        Ip::V6(a) => a[0] == 0xFF,
    }
}
/// An IPv4 fragment after the first: what follows its IP header is not a transport header.
fn later_fragment(f: &[u8]) -> bool {
    f.len() >= 22 && f[12..14] == [0x08, 0x00] && (f[20] & 0x1F != 0 || f[21] != 0)
}

impl Feed {
    fn find(&mut self, mac: &[u8; 6]) -> Option<usize> {
        if !(self.used[self.hint] && self.macs[self.hint] == *mac) {
            self.hint = (0..DEVS).find(|&i| self.used[i] && self.macs[i] == *mac)?;
        }
        Some(self.hint)
    }

    /// The slot of `mac`, taking a free one for a new device.
    fn slot(&mut self, mac: &[u8; 6], now: u32) -> Option<usize> {
        let i = match self.find(mac) {
            Some(i) => i,
            None => {
                let Some(i) = self.used.iter().position(|u| !u) else {
                    self.c.no_slot += 1;
                    self.full = true;
                    return None;
                };
                self.used[i] = true;
                self.did[i] = 0;
                self.per[i] = (0, 0);
                self.macs[i] = *mac;
                i
            }
        };
        self.seen[i] = now;
        Some(i)
    }

    fn push(&mut self, kind: u8, slot: usize, port: u16, now: u32, a: u64, b: u64) {
        if self.n == BATCH {
            self.flush(now);
        }
        if let Some(e) = gs::encode_event(kind, slot as u8, port, now, a, b) {
            self.batch[self.n * gs::EV_SIZE..(self.n + 1) * gs::EV_SIZE].copy_from_slice(&e);
            self.n += 1;
            self.did[slot] = self.did[slot].saturating_add(1);
        }
    }

    fn flush(&mut self, now: u32) {
        let n = core::mem::take(&mut self.n);
        if n == 0 {
            return;
        }
        if now < self.hold_until {
            self.c.dropped += n as u64;
            return;
        }
        match crate::graphhost::events(&self.batch[..n * gs::EV_SIZE]) {
            Some(gs::ST_OK) => self.c.delivered += n as u64,
            // every record came from encode_event: a refusal is the server disagreeing with a valid batch
            Some(_) => self.c.dropped += n as u64,
            None => {
                self.c.dropped += n as u64;
                self.hold_until = now.saturating_add(HOLD_S);
            }
        }
    }

    fn remember(&mut self, slot: usize, addr: u64, name: u64, now: u32) {
        let key = ans_key(slot, addr);
        let base = key as usize % (ANS_N / ANS_WAYS) * ANS_WAYS;
        let set = &mut self.ans[base..base + ANS_WAYS];
        let j = match set.iter().position(|e| e.key == key).or_else(|| set.iter().position(|e| e.key == 0)) {
            Some(j) => j,
            None => {
                let j = (0..ANS_WAYS).min_by_key(|&i| set[i].ts).unwrap_or(0);
                if now.saturating_sub(set[j].ts) < ANS_TTL_S {
                    self.c.answers_lost += 1;
                }
                j
            }
        };
        set[j] = Ans { key, name, ts: now, slot: slot as u8 };
        self.c.remembered += 1;
    }

    /// A device's question: from which port, to which server, with which number, for which name. Its reply has the same.
    fn open_key(slot: usize, port: u16, server: &Ip, txid: u16, name: u64) -> u64 {
        id(b'q', &[&[slot as u8], &port.to_le_bytes(), ip_bytes(server), &txid.to_le_bytes(), &name.to_le_bytes()])
    }

    /// The device asked. The place of its set that is free, or the oldest.
    fn ask(&mut self, key: u64, now: u32) {
        let base = key as usize % (OPEN_N / OPEN_WAYS) * OPEN_WAYS;
        let set = &mut self.open[base..base + OPEN_WAYS];
        let j = set.iter().position(|e| e.0 == key).unwrap_or_else(|| (0..OPEN_WAYS).min_by_key(|&i| if set[i].0 == 0 { 0 } else { set[i].1.saturating_add(1) }).unwrap_or(0));
        set[j] = (key, now);
    }

    /// Did it ask this within `OPEN_S`? A frame that only looks like a reply (anybody on the network can send one) would
    /// give an address the name of somebody else.
    fn asked_for(&self, key: u64, now: u32) -> bool {
        let base = key as usize % (OPEN_N / OPEN_WAYS) * OPEN_WAYS;
        self.open[base..base + OPEN_WAYS].iter().any(|e| e.0 == key && now.saturating_sub(e.1) <= OPEN_S)
    }

    fn recall(&self, slot: usize, addr: u64, now: u32) -> Option<u64> {
        let key = ans_key(slot, addr);
        let base = key as usize % (ANS_N / ANS_WAYS) * ANS_WAYS;
        self.ans[base..base + ANS_WAYS].iter().find(|e| e.key == key && now.saturating_sub(e.ts) < ANS_TTL_S).map(|e| e.name)
    }

    /// Is this packet the first of its UDP flow, or the first after 120 s of silence? Records it.
    fn udp_new(&mut self, slot: usize, p: &neuro_dp::Pkt, now: u32) -> bool {
        let key = id(b'u', &[&[slot as u8], ip_bytes(&p.src), ip_bytes(&p.dst), &p.sport.to_le_bytes(), &p.dport.to_le_bytes()]);
        let base = key as usize % (UDP_N / UDP_WAYS) * UDP_WAYS;
        let set = &mut self.udp[base..base + UDP_WAYS];
        if let Some(e) = set.iter_mut().find(|e| e.key == key) {
            let new = now.saturating_sub(e.ts) >= UDP_IDLE_S;
            e.ts = now;
            return new;
        }
        let j = set.iter().position(|e| e.key == 0).unwrap_or_else(|| {
            let j = (0..UDP_WAYS).min_by_key(|&i| set[i].ts).unwrap_or(0);
            if now.saturating_sub(set[j].ts) < UDP_IDLE_S {
                self.c.udp_evicted += 1;
            }
            j
        });
        set[j] = Flow { key, ts: now, slot: slot as u8 };
        true
    }

    /// One frame at the Wi-Fi boundary: sent by a client (`from_station`), or on its way to one.
    fn frame(&mut self, f: &[u8], from_station: bool, now: u32) {
        let Some(p) = neuro_dp::parse(f) else { return };
        let dns = p.proto == 17 && (if from_station { p.dport } else { p.sport }) == 53;
        let syn = p.proto == 6 && p.flags & 0x12 == 0x02;
        // a TLS record with a ClientHello, to TCP 443: the connection says its server's name
        let hello = from_station && p.proto == 6 && p.dport == 443 && p.payload.len() >= 43 && p.payload[0] == 22 && p.payload[5] == 1;
        // a plain HTTP request to TCP 80: its Host header names the server
        let request = from_station && p.proto == 6 && p.dport == 80 && http_method(p.payload);
        // most frames end here: data of an open TCP connection, or anything but a DNS reply towards a client
        if !(dns || hello || request || from_station && (syn || p.proto == 17)) {
            return;
        }
        if later_fragment(f) {
            self.c.fragments += 1;
            return;
        }
        let mac = if from_station { p.src_mac } else { p.dst_mac };
        if mac[0] & 1 != 0 {
            return; // group-addressed: not a device
        }
        let mut name = [0u8; NAME];
        let mut rd = [0u8; NAME];
        if dns {
            let Some((txid, _, reply, n)) = neuro_dp::dns_question(p.payload, &mut name) else { return };
            if reply == from_station {
                return;
            }
            // a reply names a device only if the device has asked before
            let Some(slot) = (if from_station { self.slot(&mac, now) } else { self.find(&mac) }) else { return };
            let rn = neuro_dp::registered_domain(&name[..n], &mut rd);
            let nid = id(b'n', &[&rd[..rn]]);
            // the whole name, not only its domain: the reply has to be to this question
            let whole = id(b'n', &[&name[..n]]);
            if from_station {
                self.note_name(nid, &rd[..rn], now);
                self.ask(Self::open_key(slot, p.sport, &p.dst, txid, whole), now);
                self.c.asked += 1;
                self.push(gs::EV_ASKED, slot, 0, now, nid, 0);
            } else if !self.asked_for(Self::open_key(slot, p.dport, &p.src, txid, whole), now) {
                self.c.not_asked += 1;
            } else {
                self.note_name(nid, &rd[..rn], now);
                neuro_dp::dns_answers(p.payload, |a| self.remember(slot, addr_id(&a), nid, now));
            }
            return;
        }
        if group(&p.dst) || p.dst_mac[0] & 1 != 0 {
            return;
        }
        let Some(slot) = self.slot(&mac, now) else { return };
        let aid = addr_id(&p.dst);
        if hello {
            self.said(slot, aid, p.sport, p.payload, now);
            return;
        }
        if request {
            let mut h = [0u8; 255];
            match http_host(p.payload, &mut h) {
                Some(n) => {
                    self.c.said_http += 1;
                    self.said_name(slot, aid, p.sport, &h[..n], now);
                }
                None => self.c.hello_unread += 1,
            }
            return;
        }
        if !syn && !self.udp_new(slot, &p, now) {
            return;
        }
        if syn {
            self.c.tcp += 1;
        } else {
            self.c.udp += 1;
        }
        self.push(if syn { gs::EV_TCP } else { gs::EV_UDP }, slot, p.dport, now, aid, 0);
        if let Some(nid) = self.recall(slot, aid, now) {
            self.c.answered += 1;
            if p.dport == 443 || syn && p.dport == 80 {
                self.wait(slot, aid, nid, now); // its hello (TLS, or QUIC with quictap) or its request may say the name
            } else {
                self.c.joined += 1;
                self.push(gs::EV_NAME_JOINED, slot, 0, now, nid, aid);
            }
        }
    }

    /// A ClientHello of `slot`'s connection to `aid`: its server name, as a registered domain, is a said name.
    fn said(&mut self, slot: usize, aid: u64, sport: u16, hello: &[u8], now: u32) {
        let Some(h) = crate::tlshello::client_hello(hello).filter(|h| h.sni_len > 0) else {
            self.c.hello_unread += 1;
            return;
        };
        self.said_name(slot, aid, sport, &h.sni[..h.sni_len as usize], now);
    }

    /// Keep `nid`'s name (ADR 0089 KN-6). Sets of `NAMES_WAYS`; a full set gives up its least recent name.
    fn note_name(&mut self, nid: u64, rd: &[u8], now: u32) {
        let base = (nid as usize % (NAMES_N / NAMES_WAYS)) * NAMES_WAYS;
        let set = &mut self.names[base..base + NAMES_WAYS];
        let k = rd.len().min(NAME_KEEP);
        let len = k as u8 | if rd.len() > NAME_KEEP { 0x80 } else { 0 };
        if let Some(e) = set.iter_mut().find(|e| e.id == nid) {
            e.ts = now;
            // the id is a hash: another name with the same id must never be shown under it, and neither may the first
            if e.len & 0x40 == 0 && (e.len != len || e.name[..k] != rd[..k]) {
                e.len |= 0x40;
                self.c.names_clash += 1;
            }
            return;
        }
        let j = match set.iter().position(|e| e.id == 0) {
            Some(j) => j,
            None => {
                self.c.names_full += 1;
                (0..NAMES_WAYS).min_by_key(|&i| set[i].ts).unwrap_or(0)
            }
        };
        let mut name = [0u8; NAME_KEEP];
        name[..k].copy_from_slice(&rd[..k]);
        set[j] = NameRec { id: nid, ts: now, len, name };
    }

    /// A server name the connection said (lowercase, [a-z0-9.-]), as a registered domain: a said edge.
    /// The same name from the same source port within `PEND_S` is the same connection saying it again (a hello
    /// sent again, the next request of a kept-alive HTTP connection): counted `said_again`, no second event.
    /// Seen on the CM5 2026-12-23: 8 TLS connections gave 10 said events.
    fn said_name(&mut self, slot: usize, aid: u64, sport: u16, name: &[u8], now: u32) {
        let mut rd = [0u8; NAME];
        let rn = neuro_dp::registered_domain(name, &mut rd);
        let nid = id(b'n', &[&rd[..rn]]);
        self.note_name(nid, &rd[..rn], now);
        let key = ans_key(slot, aid);
        match self.pend.iter().position(|e| e.key == key) {
            Some(j) if !self.pend[j].said => {
                let e = &mut self.pend[j];
                if e.name == nid {
                    self.c.said_same += 1;
                    self.per[slot].0 += 1;
                } else {
                    self.c.said_other += 1;
                    self.per[slot].1 += 1;
                }
                // the join is not sent; the entry stays as a mark until PEND_S, so a join after it is not sent either
                e.said = true;
                e.ts = now;
                e.name = nid;
                e.port = sport;
            }
            Some(j) if sport != 0 && self.pend[j].port == sport && self.pend[j].name == nid => {
                self.c.said_again += 1;
                return;
            }
            Some(j) => {
                // another connection to the address (or another name on it): said; the mark follows the newest
                self.pend[j].name = nid;
                self.pend[j].port = sport;
            }
            None => {
                // the hello came before the connection's join (or the join has none): a mark for PEND_S
                let j = self.free_pend(now);
                self.pend[j] = Pend { key, slot: slot as u8, addr: aid, name: nid, ts: now, said: true, port: sport };
            }
        }
        self.c.said += 1;
        self.push(gs::EV_NAME_SAID, slot, 0, now, nid, aid);
    }

    /// Hold a join until the connection's hello, or `PEND_S`. One per (device, address): a second SYN renews nothing.
    fn wait(&mut self, slot: usize, aid: u64, nid: u64, now: u32) {
        let key = ans_key(slot, aid);
        if self.pend.iter().any(|e| e.key == key) {
            return; // waiting already, or its connection said the name
        }
        let j = self.free_pend(now);
        self.pend[j] = Pend { key, slot: slot as u8, addr: aid, name: nid, ts: now, said: false, port: 0 };
    }

    /// A free entry; when all are taken, the oldest goes (a waiting join is sent early, a mark is dropped).
    fn free_pend(&mut self, now: u32) -> usize {
        if let Some(j) = self.pend.iter().position(|e| e.key == 0) {
            return j;
        }
        let j = (0..PEND_N).min_by_key(|&i| self.pend[i].ts).unwrap_or(0);
        let e = self.pend[j];
        self.c.pend_full += 1;
        if !e.said {
            self.c.joined += 1;
            self.push(gs::EV_NAME_JOINED, e.slot as usize, 0, now, e.name, e.addr);
        }
        self.pend[j].key = 0;
        j
    }

    /// The joins whose connection said no name in `PEND_S`.
    fn joins_due(&mut self, now: u32) {
        for j in 0..PEND_N {
            let e = self.pend[j];
            if e.key != 0 && now.saturating_sub(e.ts) >= PEND_S {
                self.pend[j].key = 0;
                if !e.said {
                    self.c.joined += 1;
                    self.push(gs::EV_NAME_JOINED, e.slot as usize, 0, now, e.name, e.addr);
                }
            }
        }
    }

    /// Deliver what is pending; once an hour sweep the graph and free the slots of devices it no longer knows.
    fn beat(&mut self, now: u32) {
        self.joins_due(now);
        self.flush(now);
        self.make_room(now);
        if now.saturating_sub(self.swept) < SWEEP_S || now < self.hold_until {
            return;
        }
        self.swept = now;
        if crate::graphhost::sweep(now) != Some(gs::ST_OK) {
            self.hold_until = now.saturating_add(HOLD_S);
            return;
        }
        for i in 0..DEVS {
            if self.used[i] && now.saturating_sub(self.seen[i]) > SLOT_IDLE_S {
                self.used[i] = false;
            }
        }
        // an answer is joined for a day after it, and the edge lives for the window: by then no edge shows the name
        for e in self.names.iter_mut().filter(|e| now.saturating_sub(e.ts) > SLOT_IDLE_S + ANS_TTL_S) {
            *e = NO_NAME;
        }
    }

    /// One slot a beat, and only when a new device found none: the longest silent of the devices that did next to nothing.
    /// What it did goes from the graph with it, so the next device never carries it.
    fn make_room(&mut self, now: u32) {
        if !core::mem::take(&mut self.full) || now < self.hold_until {
            return;
        }
        let few = |i: &usize| self.used[*i] && self.did[*i] <= FEW && now.saturating_sub(self.seen[*i]) >= FEW_IDLE_S;
        let Some(i) = (0..DEVS).filter(few).min_by_key(|&i| self.seen[i]) else { return };
        if self.forget(i, now) {
            self.used[i] = false;
            self.c.gave_way += 1;
        } else {
            self.hold_until = now.saturating_add(HOLD_S);
        }
    }

    /// The owner erases one device: its history in the graph server, and what is held here for it. False: the server did
    /// not do it, and nothing may be said to be gone.
    ///
    /// The device keeps its slot, with its MAC and without anything it did: the sign-in list names its device by it.
    fn erase(&mut self, slot: usize, now: u32) -> bool {
        let done = self.forget(slot, now);
        if done {
            self.drop_names(slot);
        }
        done
    }

    /// All that is known of a slot's device but the names' texts, which age out.
    fn forget(&mut self, slot: usize, now: u32) -> bool {
        // what waits goes first, so nothing old arrives after the erase
        for e in self.pend.iter_mut().filter(|e| e.slot as usize == slot) {
            *e = NO_PEND;
        }
        self.flush(now);
        if crate::graphhost::forget_device(slot as u8) != Some(gs::ST_OK) {
            return false;
        }
        for e in self.ans.iter_mut().filter(|e| e.slot as usize == slot) {
            *e = NO_ANS;
        }
        for e in self.udp.iter_mut().filter(|e| e.slot as usize == slot) {
            *e = NO_FLOW;
        }
        self.per[slot] = (0, 0);
        true
    }

    /// Only this side holds a name's text. The names that another device's edges, waiting joins or answers use stay; every
    /// other goes. When the server fails in between, its table is empty and so more names go: they come back with the next
    /// question.
    fn drop_names(&mut self, but: usize) {
        let mut keep = [0u64; NAMES_N / 64];
        let names = &self.names;
        let mut mark = |id: u64| {
            let base = (id as usize % (NAMES_N / NAMES_WAYS)) * NAMES_WAYS;
            if let Some(j) = (base..base + NAMES_WAYS).find(|&j| id != 0 && names[j].id == id) {
                keep[j / 64] |= 1 << (j % 64);
            }
        };
        for dev in (0..DEVS).filter(|&i| self.used[i] && i != but) {
            let _ = crate::graphhost::walk(dev as u8, |r| match r.edge.kind {
                Kind::Asked => mark(r.edge.to),
                Kind::Answered => mark(r.edge.from),
                _ => {}
            });
        }
        self.pend.iter().for_each(|e| mark(e.name));
        self.ans.iter().for_each(|e| mark(e.name));
        for j in (0..NAMES_N).filter(|j| keep[j / 64] >> (j % 64) & 1 == 0) {
            self.names[j] = NO_NAME;
        }
    }
}

/// The AP loop's tap: a frame a client sent (`from_station`), or one on its way to a client.
#[cfg_attr(not(feature = "apmode"), allow(dead_code))] // the AP loop (apmode) calls it; QEMU mcserve has no AP loop
pub fn tap(f: &[u8], from_station: bool) {
    let t0 = crate::clock::ticks();
    feed().frame(f, from_station, now_s());
    // the tap's own time, for the cost question of ADR 0089 A2.5: every frame of a station passes here first
    let d = crate::clock::ticks().wrapping_sub(t0);
    // SAFETY: core 0 only, the AP loop (as `feed`).
    let t = unsafe { &mut *core::ptr::addr_of_mut!(TAP_TIME) };
    let i = usize::from(from_station);
    t[i].0 += 1;
    t[i].1 += d;
    t[i].2 = t[i].2.max(d);
}
/// (calls, ticks in all, worst ticks) of `tap`: [frames to a station, frames from a station].
static mut TAP_TIME: [(u64, u64, u64); 2] = [(0, 0, 0); 2];

/// A ClientHello `quictap` assembled from a device's QUIC Initials (`record` as `tlshello::quic_client_hello` takes
/// it), sent to `dst` (an IPv4 address in the first 4 bytes, or IPv6). Only a device the feed already knows: its
/// UDP 443 flow passed `tap` first on the same frame.
#[cfg(feature = "quictap")]
pub fn said_quic(mac: &[u8; 6], dst: &[u8; 16], v6: bool, record: &[u8]) {
    let f = feed();
    let Some(slot) = f.find(mac) else { return };
    let ip = if v6 { Ip::V6(*dst) } else { Ip::V4([dst[0], dst[1], dst[2], dst[3]]) };
    let now = now_s();
    let before = f.c.said;
    f.said(slot, addr_id(&ip), 0, record, now);
    if f.c.said != before {
        f.c.said_quic += 1;
    }
}
/// `said` so far (the QUIC tap's self-test).
#[cfg(all(feature = "quictap", not(feature = "cm5")))]
pub fn said_count() -> u64 {
    feed().c.said
}
/// Self-tests: a device the feed knows, as `tap` would have made it.
#[cfg(not(feature = "cm5"))]
pub fn know(mac: &[u8; 6]) {
    let _ = feed().slot(mac, now_s());
}

/// The AP loop's beat.
#[cfg_attr(not(feature = "apmode"), allow(dead_code))] // as `tap`
pub fn beat() {
    feed().beat(now_s());
}

/// The `feed` object of `GET /api/graph`. Counts only.
pub fn render(w: &mut crate::mcstate::JsonBuf) {
    let f = feed();
    let c = f.c;
    // SAFETY: core 0 only (as `feed`).
    let tt = unsafe { *core::ptr::addr_of!(TAP_TIME) };
    let freq = crate::clock::freq().max(1);
    let ns = |t: u64| t.saturating_mul(1_000_000_000) / freq;
    let _ = write!(w, "{{\"devices\":{},\"pending\":{},\"asked\":{},\"answered\":{},\"said\":{},\"joined\":{},\"said_same\":{},\"said_other\":{},\"hello_unread\":{},\"waiting\":{},\"said_quic\":{},\"said_http\":{},\"said_again\":{},\"pend_full\":{},\"tcp\":{},\"udp\":{},\"remembered\":{},\"answers_lost\":{},\"not_asked\":{},\"udp_evicted\":{},\"fragments\":{},\"no_slot\":{},\"gave_way\":{},\"delivered\":{},\"dropped\":{},\"tap\":{{\"from_station\":{{\"calls\":{},\"avg_ns\":{},\"worst_ns\":{}}},\"to_station\":{{\"calls\":{},\"avg_ns\":{},\"worst_ns\":{}}}}},\"since_s\":{},\"names_held\":{},\"names_full\":{},\"names_clash\":{},\"per_device\":[",
        f.used.iter().filter(|u| **u).count(), f.n, c.asked, c.answered, c.said, c.joined, c.said_same, c.said_other, c.hello_unread, f.pend.iter().filter(|e| e.key != 0 && !e.said).count(), c.said_quic, c.said_http, c.said_again, c.pend_full, c.tcp, c.udp, c.remembered, c.answers_lost, c.not_asked, c.udp_evicted, c.fragments, c.no_slot, c.gave_way, c.delivered, c.dropped, tt[1].0, ns(tt[1].1 / tt[1].0.max(1)), ns(tt[1].2), tt[0].0, ns(tt[0].1 / tt[0].0.max(1)), ns(tt[0].2), crate::clock::ticks() / freq, f.names.iter().filter(|e| e.id != 0).count(), c.names_full, c.names_clash);
    // the counts are since the boot (`since_s` seconds ago); a device's since its slot was taken. While there is room.
    let mut first = true;
    for i in (0..DEVS).filter(|&i| f.used[i] && f.per[i] != (0, 0)) {
        if w.len + 96 > w.capacity() {
            break;
        }
        let _ = write!(w, "{}{{\"dev\":{},\"said_same\":{},\"said_other\":{}}}", if first { "" } else { "," }, i, f.per[i].0, f.per[i].1);
        first = false;
    }
    let _ = write!(w, "]}}");
}

/// The registered domain the feed holds for a name's id, and whether it was cut to `NAME_KEEP` bytes. None for an id
/// that is not a name's, a name the record no longer holds, or an id two names made.
pub fn name_of(nid: u64) -> Option<(&'static [u8], bool)> {
    let f = feed();
    let base = (nid as usize % (NAMES_N / NAMES_WAYS)) * NAMES_WAYS;
    let e = f.names[base..base + NAMES_WAYS].iter().find(|e| e.id == nid && nid != 0 && e.len & 0x40 == 0)?;
    Some((&e.name[..(e.len & 0x3f) as usize], e.len & 0x80 != 0))
}

/// `[P-graphfeed]` (QEMU has no AP loop): built frames through the real feed into the real server.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    use neuro_core::graphtab::Hop;
    const D1: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const D2: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const AP: [u8; 6] = [2, 0, 0, 0, 0, 0xFE];
    const A1: [u8; 4] = [198, 51, 100, 1];
    const A2: [u8; 4] = [198, 51, 100, 2];
    const LAN: [u8; 4] = [192, 0, 2, 10];
    /// Ethernet + IPv4 + TCP (`flags`) or UDP (`flags` = None) + `body`. Returns the length.
    #[allow(clippy::too_many_arguments)] // a packet's fields, spelled out
    fn pkt(b: &mut [u8; 256], smac: [u8; 6], dmac: [u8; 6], s: [u8; 4], d: [u8; 4], sp: u16, dp: u16, flags: Option<u8>, body: &[u8]) -> usize {
        *b = [0; 256];
        b[..6].copy_from_slice(&dmac);
        b[6..12].copy_from_slice(&smac);
        b[12..16].copy_from_slice(&[0x08, 0, 0x45, 0]);
        b[23] = if flags.is_some() { 6 } else { 17 };
        b[26..30].copy_from_slice(&s);
        b[30..34].copy_from_slice(&d);
        b[34..36].copy_from_slice(&sp.to_be_bytes());
        b[36..38].copy_from_slice(&dp.to_be_bytes());
        let h = if let Some(fl) = flags {
            b[46] = 0x50;
            b[47] = fl;
            54
        } else {
            42
        };
        b[h..h + body.len()].copy_from_slice(body);
        let ip = (h - 14 + body.len()) as u16;
        b[16..18].copy_from_slice(&ip.to_be_bytes());
        h + body.len()
    }
    // the question www.example.com A, and its reply with two A records
    let mut q = [0u8; 33];
    q[2] = 1;
    q[5] = 1;
    q[12..].copy_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    let mut r = [0u8; 65];
    r[..33].copy_from_slice(&q);
    r[2] = 0x81;
    r[7] = 2;
    for (i, a) in [A1, A2].iter().enumerate() {
        let o = 33 + 16 * i;
        r[o..o + 12].copy_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r[o + 12..o + 16].copy_from_slice(a);
    }
    // start from nothing: an earlier self-test (the QUIC tap's) may have left a device and an event here
    unsafe { core::ptr::write_bytes(core::ptr::addr_of_mut!(FEED), 0, 1) };
    let _ = crate::graphhost::forget();
    let ok0 = crate::graphhost::stats().map_or(0, |s| s.events_ok);
    let f = feed();
    let mut b = [0u8; 256];
    // 1. device 1 asks; the reply is remembered and sends nothing
    let n = pkt(&mut b, D1, AP, LAN, [192, 0, 2, 1], 40000, 53, None, &q);
    f.frame(&b[..n], true, 100);
    let n = pkt(&mut b, AP, D1, [192, 0, 2, 1], LAN, 53, 40000, None, &r);
    f.frame(&b[..n], false, 100);
    let asked = f.n == 1 && f.c.asked == 1 && f.c.remembered == 2;
    // 1b. what only looks like its reply: another number, another server, another port, too late. Nothing is remembered
    let (mut r2, server) = (r, [192, 0, 2, 1]);
    r2[1] ^= 1;
    let mut forged = |s: [u8; 4], port: u16, body: &[u8], now: u32| {
        let n = pkt(&mut b, AP, D1, s, LAN, 53, port, None, body);
        f.frame(&b[..n], false, now);
    };
    forged(server, 40000, &r2, 100);
    forged([192, 0, 2, 9], 40000, &r, 100);
    forged(server, 40009, &r, 100);
    forged(server, 40000, &r, 101 + OPEN_S);
    let asked = asked && f.c.remembered == 2 && f.c.not_asked == 4 && f.n == 1;
    // 2. it connects to the first answer: the connection, then the answer. The rest of the connection adds nothing
    let n = pkt(&mut b, D1, AP, LAN, A1, 40001, 443, Some(0x02), &[]);
    f.frame(&b[..n], true, 101);
    // to TCP 443 the join waits for the connection's own name; none comes, so after 3 s it is sent as joined
    let held = f.n == 2 && f.batch[gs::EV_SIZE] == gs::EV_TCP && f.c.answered == 1 && f.c.joined == 0;
    let n = pkt(&mut b, D1, AP, LAN, A1, 40001, 443, Some(0x10), b"data");
    f.frame(&b[..n], true, 101);
    f.joins_due(103);
    let early = f.n == 2;
    f.joins_due(104);
    let order = held && early && f.n == 3 && f.batch[2 * gs::EV_SIZE] == gs::EV_NAME_JOINED && f.c.joined == 1;
    // 2b. it connects to the second answer and its ClientHello says the name: said, and the waiting join is dropped.
    // A hello for a name no answer gave is said too; a hello without a server name is counted and says nothing
    fn hello(o: &mut [u8; 128], name: &[u8]) -> usize {
        let e = if name.is_empty() { 0 } else { 9 + name.len() };
        let hs = 2 + 32 + 1 + 2 + 2 + 2 + 2 + e;
        o[..9].copy_from_slice(&[22, 3, 1, 0, (hs + 4) as u8, 1, 0, 0, hs as u8]);
        o[9..11].copy_from_slice(&[3, 3]);
        o[11..43].fill(7);
        o[43..50].copy_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        o[50..52].copy_from_slice(&(e as u16).to_be_bytes());
        if e != 0 {
            let l = name.len() as u8;
            o[52..61].copy_from_slice(&[0, 0, 0, l + 5, 0, l + 3, 0, 0, l]);
            o[61..61 + name.len()].copy_from_slice(name);
        }
        52 + e
    }
    let mut hb = [0u8; 128];
    let n = pkt(&mut b, D1, AP, LAN, A2, 40003, 443, Some(0x02), &[]);
    f.frame(&b[..n], true, 104);
    let hn = hello(&mut hb, b"WWW.example.com");
    let n = pkt(&mut b, D1, AP, LAN, A2, 40003, 443, Some(0x18), &hb[..hn]);
    f.frame(&b[..n], true, 104);
    f.joins_due(200);
    let said1 = f.n == 5 && f.batch[3 * gs::EV_SIZE] == gs::EV_TCP && f.batch[4 * gs::EV_SIZE] == gs::EV_NAME_SAID && f.c.said == 1 && f.c.said_same == 1 && f.c.joined == 1 && f.c.answered == 2;
    // the said name and the joined one are one name: the same id in both events
    let same_id = f.batch[2 * gs::EV_SIZE + 8..2 * gs::EV_SIZE + 16] == f.batch[4 * gs::EV_SIZE + 8..4 * gs::EV_SIZE + 16];
    let hn = hello(&mut hb, b"");
    let n = pkt(&mut b, D1, AP, LAN, A2, 40003, 443, Some(0x18), &hb[..hn]);
    f.frame(&b[..n], true, 104);
    let used = order && said1 && same_id && f.n == 5 && f.c.hello_unread == 1 && f.c.said == 1;
    // 3. a UDP flow counts once, and again after 120 s of silence; multicast and a later fragment do not count
    let n = pkt(&mut b, D2, AP, LAN, A2, 5000, 443, None, b"x");
    f.frame(&b[..n], true, 200);
    f.frame(&b[..n], true, 319);
    f.frame(&b[..n], true, 438);
    let once = f.c.udp == 1;
    f.frame(&b[..n], true, 558);
    let again = f.c.udp == 2;
    b[21] = 1;
    b[34] ^= 1; // other bytes where the ports would be
    f.frame(&b[..n], true, 559);
    let n = pkt(&mut b, D2, [1, 0, 0x5E, 0, 0, 0xFB], LAN, [224, 0, 0, 251], 5353, 5353, None, b"x");
    f.frame(&b[..n], true, 559);
    // device 2 never asked: its connection to an address device 1 was answered with carries no name
    let udp = once && again && f.c.udp == 2 && f.c.fragments == 1 && f.c.answered == 2;
    // 4. an answer is good for 24 h
    let n = pkt(&mut b, D1, AP, LAN, A2, 40002, 443, Some(0x02), &[]);
    f.frame(&b[..n], true, 100 + ANS_TTL_S);
    let aged = f.c.tcp == 3 && f.c.answered == 2;
    // 5. delivered: the server has the graph, and used every answer. asked + tcp + joined + tcp + said + udp x 2 (one
    // edge) + tcp (the same edge again). Device 1's walk: its three own edges, and the name behind each of its two addresses
    f.flush(100 + ANS_TTL_S);
    let st = crate::graphhost::stats();
    let (mut own, mut named) = (0, 0);
    let total = crate::graphhost::walk(0, |w| match w.hop {
        Hop::Own => own += 1,
        Hop::Named { asked } => named += u32::from(asked),
    });
    let stored = f.c.delivered == 8 && f.c.dropped == 0 && st.is_some_and(|s| s.events_ok.wrapping_sub(ok0) == 8 && s.edges == 6 && s.answers_unused == 0) && total == Some(5) && own == 3 && named == 2;
    // 5b. a hello that comes before its connection's join (QUIC: quictap after the tap) leaves a mark: the join that
    // follows is not sent, and the mark goes after 3 s without an event
    let a3 = addr_id(&Ip::V4([198, 51, 100, 3]));
    let (n0, j0) = (f.n, f.c.joined);
    let hn = hello(&mut hb, b"example.org");
    f.said(0, a3, 0, &hb[..hn], 700);
    f.wait(0, a3, 77, 700);
    f.joins_due(703);
    let marked = f.n == n0 + 1 && f.batch[n0 * gs::EV_SIZE] == gs::EV_NAME_SAID && f.c.joined == j0 && f.pend.iter().all(|e| e.key == 0);
    let stored = stored && marked;
    // 5c. a plain HTTP request to TCP 80: the join waits, the Host header says the name (port and case dropped), the
    // waiting join is dropped; a Host that is an address says nothing; a request without Host says nothing
    let n0 = f.n;
    let n = pkt(&mut b, D1, AP, LAN, A2, 40010, 80, Some(0x02), &[]);
    f.frame(&b[..n], true, 800);
    let waits = f.n == n0 + 1 && f.pend.iter().any(|e| e.key != 0 && !e.said);
    let n = pkt(&mut b, D1, AP, LAN, A2, 40010, 80, Some(0x18), b"GET / HTTP/1.1\r\nUser-Agent: t\r\nHOST: WWW.Example.com:8080\r\n\r\n");
    f.frame(&b[..n], true, 800);
    let http_said = waits && f.n == n0 + 2 && f.batch[(n0 + 1) * gs::EV_SIZE] == gs::EV_NAME_SAID && f.c.said_http == 1
        && f.batch[(n0 + 1) * gs::EV_SIZE + 8..(n0 + 1) * gs::EV_SIZE + 16] == id(b'n', &[b"example.com"]).to_le_bytes(); // the DNS name's id
    let u0 = f.c.hello_unread;
    for body in [&b"GET / HTTP/1.1\r\nHost: 198.51.100.2\r\n\r\n"[..], b"GET / HTTP/1.0\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n"] {
        let n = pkt(&mut b, D1, AP, LAN, A2, 40011, 80, Some(0x18), body);
        f.frame(&b[..n], true, 801);
    }
    let http_none = f.n == n0 + 2 && f.c.hello_unread == u0 + 3 && f.c.said_http == 1;
    // the same request again on the same connection: counted, not sent; from another port: said
    let n = pkt(&mut b, D1, AP, LAN, A2, 40010, 80, Some(0x18), b"GET /2 HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
    f.frame(&b[..n], true, 801);
    let again = f.n == n0 + 2 && f.c.said_again == 1;
    let n = pkt(&mut b, D1, AP, LAN, A2, 40012, 80, Some(0x18), b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n");
    f.frame(&b[..n], true, 801);
    let http_none = http_none && again && f.n == n0 + 3 && f.c.said_again == 1;
    f.joins_due(810);
    let stored = stored && http_said && http_none && f.n == n0 + 3;
    // per device: the counts of the devices add up to the feed's
    let stored = stored && f.per.iter().map(|p| p.0 as u64).sum::<u64>() == f.c.said_same && f.per.iter().map(|p| p.1 as u64).sum::<u64>() == f.c.said_other && f.c.said_same >= 2;
    // the id-to-name record: the names the feed made ids for are held and read back; a long one is cut and says so;
    // a ninth name of one set takes the place of its least recent
    let eid = id(b'n', &[b"example.com"]);
    let held = f.names.iter().any(|e| e.id == eid && &e.name[..(e.len & 0x7f) as usize] == b"example.com" && e.len & 0x80 == 0);
    let long = [b'a'; 60];
    f.note_name(77 * (NAMES_N / NAMES_WAYS) as u64 + 5, &long, 900);
    let cut = f.names.iter().any(|e| e.id == 77 * (NAMES_N / NAMES_WAYS) as u64 + 5 && e.len == 0x80 | NAME_KEEP as u8);
    let r0 = f.c.names_full;
    for i in 0..NAMES_WAYS as u64 {
        f.note_name((100 + i) * (NAMES_N / NAMES_WAYS) as u64 + 5, b"x.example", 901 + i as u32);
    }
    let replaced = f.c.names_full == r0 + 1 && !f.names.iter().any(|e| e.id == 77 * (NAMES_N / NAMES_WAYS) as u64 + 5) && f.names.iter().filter(|e| e.id % (NAMES_N / NAMES_WAYS) as u64 == 5 && e.id != 0).count() == NAMES_WAYS;
    // a second name with a held name's id: counted once, and that id shows no name from then on
    let cid = 100 * (NAMES_N / NAMES_WAYS) as u64 + 5;
    f.note_name(cid, b"x.example", 950); // the same name again: no clash
    let same = f.c.names_clash == 0;
    f.note_name(cid, b"y.example", 951);
    f.note_name(cid, b"y.example", 952);
    let clash = same && f.c.names_clash == 1 && f.names.iter().any(|e| e.id == cid && e.len & 0x40 != 0);
    let stored = stored && held && cut && replaced && clash;
    // 6. 256 devices at most; a slot is free again only once its device is older than the window and a sweep has run
    for i in 0..DEVS as u32 {
        let _ = f.slot(&[2, 1, 0, 0, (i >> 8) as u8, i as u8], 90_000);
    }
    let late = [2, 2, 0, 0, 0, 0];
    f.did.fill(FEW + 1); // all of them did something
    let full = f.c.no_slot == 2 && f.slot(&late, 90_001).is_none();
    // two that did next to nothing, one of them named by the sign-in list: only the other gives way, after ten silent
    // minutes, only when somebody needs the slot, and with what it did
    let (gone, named) = ([2, 1, 0, 0, 0, 9], [2, 1, 0, 0, 0, 8]);
    let (g, m) = (f.find(&gone).unwrap_or(0), f.find(&named).unwrap_or(0));
    f.did[g] = 0;
    f.push(gs::EV_ASKED, g, 0, 90_002, eid, 0);
    f.seen[g] = 90_002;
    let named_ok = slot_named(&named) == Some(m as u8);
    let held_g = |want: u32| crate::graphhost::walk(g as u8, |_| {}) == Some(want);
    f.beat(90_002 + FEW_IDLE_S - 1);
    let had = held_g(1);
    let early = f.slot(&late, 90_002 + FEW_IDLE_S).is_none() && f.c.gave_way == 0; // nobody had asked before the beat
    f.beat(90_002 + FEW_IDLE_S);
    let room = early && had && named_ok && f.c.gave_way == 1 && f.find(&gone).is_none() && f.find(&named) == Some(m) && held_g(0)
        && f.slot(&late, 90_003 + FEW_IDLE_S) == Some(g);
    f.did.fill(FEW + 1);
    let late = [2, 2, 0, 0, 0, 1];
    let full = full && room && f.slot(&late, 90_004 + FEW_IDLE_S).is_none();
    f.beat(558 + SLOT_IDLE_S); // device 2, the longest silent, was last seen at 558: not past the window yet
    let kept = f.slot(&late, 558 + SLOT_IDLE_S).is_none();
    f.beat(90_001 + SLOT_IDLE_S + SWEEP_S);
    let freed = f.slot(&late, 90_002 + SLOT_IDLE_S + SWEEP_S).is_some() && crate::graphhost::stats().is_some_and(|s| s.edges == 0);
    let slots = full && kept && freed;
    // leave nothing behind (all zero is the initial state)
    unsafe { core::ptr::write_bytes(core::ptr::addr_of_mut!(FEED), 0, 1) };
    let _ = crate::graphhost::forget();
    let pass = asked && used && udp && aged && stored && slots;
    arch_aarch64::_print(format_args!(
        " [P-graphfeed] {} — ADR 0089 KN-6 frames to graph events (ids only, observe-only): a query is asked, its reply only remembered, and one to no question of the device not at all={} | the connection first; to TCP 443 its name waits 3 s, then is joined (Inferred); a ClientHello says the name (Observed) and drops the waiting join, one id for one name; a hello without a name says nothing={} | a UDP flow once and again after 120 s, no multicast, no later fragment, no other device's name={} | an answer ages out at 24 h={} | the server stored the graph and used every answer; a hello before its join leaves a mark and the join is not sent; an HTTP Host says the name, an address or no Host says nothing, the same connection saying it again is not sent, the names are held by id (a long one cut, a full set gives up its least recent, an id two names made shows none)={} | 256 device slots, reused past the window and a sweep, or when a new device finds none: the longest silent that did next to nothing gives way with its history, never one the sign-in list names={}\n",
        if pass { "PASS" } else { "FAIL" }, asked, used, udp, aged, stored, slots
    ));
    pass
}

/// The feed slot of a device the feed knows, by its MAC (`GET /api/graph/explain`). A device the feed does not know
/// gets none: this takes no slot and changes no `seen` time.
pub fn slot_of(mac: &[u8; 6]) -> Option<u8> {
    const { assert!(DEVS <= 256) };
    feed().find(mac).map(|i| i as u8)
}

/// `slot_of` for a record that names the device by its slot (the sign-in list): it does not give way to a new device.
pub fn slot_named(mac: &[u8; 6]) -> Option<u8> {
    let s = slot_of(mac)?;
    feed().did[s as usize] = u16::MAX;
    Some(s)
}

/// `POST /api/graph/forget`, body `mac=aa:bb:cc:dd:ee:ff` (ADR 0089 A6.3c): the owner erases what the evidence graph holds
/// of one device. Not erased: detections, the owner's answers to them, the sign-in list, the DNS log. A device that is
/// still there appears again with its next connection.
pub fn forget(c: &crate::actionapi::Ctx, body: &[u8]) -> Result<[u8; 6], &'static str> {
    crate::graphlabel::owner_writes(c)?;
    let mut b = [0u8; 192];
    let mac = crate::httpreq::form_get(body, "mac", &mut b).and_then(crate::actionapi::mac).ok_or("bad mac")?;
    let slot = slot_of(&mac).ok_or("unknown device")?;
    if feed().erase(slot as usize, now_s()) { Ok(mac) } else { Err("the graph server is not available") }
}

/// `[P-graphforget]` (QEMU): two devices share an address and a name, and each has one of its own. The first is erased.
#[cfg(not(feature = "cm5"))]
pub fn forget_selftest() -> bool {
    const D: [[u8; 6]; 2] = [[2, 0, 0, 0, 0, 0x21], [2, 0, 0, 0, 0, 0x22]];
    const NAMES: [&[u8]; 3] = [b"shared.example", b"first.example", b"second.example"];
    const ADDRS: [[u8; 4]; 3] = [[198, 51, 100, 20], [198, 51, 100, 21], [198, 51, 100, 22]];
    let start = || {
        // SAFETY: as `selftest`: at boot, one core
        unsafe { core::ptr::write_bytes(core::ptr::addr_of_mut!(FEED), 0, 1) };
        let _ = crate::graphhost::forget();
    };
    /// Everything a walk from the slot gives: how many records, and their sum in an order of its own.
    fn all(slot: u8) -> (Option<u32>, u64) {
        let mut h = 0u64;
        let t = crate::graphhost::walk(slot, |r| {
            let e = r.edge;
            h = h.rotate_left(7) ^ e.from ^ e.to.rotate_left(13) ^ (e.port as u64) << 40 ^ (e.count as u64) << 20 ^ e.last as u64;
        });
        (t, h)
    }
    start();
    let now = 100;
    let nid = NAMES.map(|n| id(b'n', &[n]));
    let aid = ADDRS.map(|a| addr_id(&Ip::V4(a)));
    let f = feed();
    let mut slots = [0usize; 2];
    for (d, own) in D.iter().zip([1usize, 2]) {
        let s = f.slot(d, now).unwrap_or(0);
        slots[own - 1] = s;
        for k in [0, own] {
            f.note_name(nid[k], NAMES[k], now);
            f.push(gs::EV_ASKED, s, 0, now, nid[k], 0);
            f.push(gs::EV_TCP, s, 443, now, aid[k], 0);
            f.push(gs::EV_NAME_SAID, s, 0, now, nid[k], aid[k]);
            f.remember(s, aid[k], nid[k], now);
        }
        f.per[s] = (3, 1);
    }
    let [first, second] = slots;
    f.flush(now);
    let before = (all(first as u8), all(second as u8));
    let there = before.0 .0 == Some(6) && before.1 .0 == Some(6) && NAMES.iter().zip(nid).all(|(n, i)| name_of(i).is_some_and(|(t, _)| t == *n));
    // of the first: an event not sent yet, a join that waits, a UDP flow. Of the second: a join that waits
    f.push(gs::EV_UDP, first, 9_999, now, aid[1], 0);
    f.wait(first, aid[1], nid[1], now);
    f.wait(second, aid[2], nid[2], now);
    f.udp[0] = Flow { key: 1, ts: now, slot: first as u8 };
    let done = f.erase(first, now);
    let mut jb = [0u8; 1024];
    // the shared address: its name is the other device's by now, and this one did not ask for it. Its own address: nothing
    let mut explained = |a: [u8; 4], want: &str, names: usize| {
        let mut jw = crate::mcstate::JsonBuf::new(&mut jb);
        crate::graphhost::render_explain(&mut jw, 7, mac_of(first as u8).as_ref(), u32::from_be_bytes(a));
        let t = core::str::from_utf8(jw.bytes()).unwrap_or("");
        t.contains(want) && t.contains("\"connections\":[],\"asked\":[],") && t.matches("\"name\":").count() == names && !t.contains("\"asked\":true")
    };
    let explain_empty = explained(ADDRS[0], "\"total\":1,\"others\":1,", 1) && explained(ADDRS[1], "\"total\":0,\"others\":0,", 0);
    let gone = done && all(first as u8).0 == Some(0) && explain_empty && f.recall(first, aid[0], now).is_none() && f.udp[0].key == 0 && f.per[first] == (0, 0);
    let text = name_of(nid[1]).is_none() && name_of(nid[0]).is_some() && name_of(nid[2]).is_some() && f.names.iter().filter(|e| e.id != 0).count() == 2;
    let other = all(second as u8) == before.1 && f.recall(second, aid[2], now) == Some(nid[2]) && f.per[second] == (3, 1);
    // three seconds later: the join of the second is sent, none of the first
    f.joins_due(now + PEND_S);
    f.flush(now + PEND_S);
    let quiet = all(first as u8).0 == Some(0) && f.c.joined == 1;
    // it keeps its number, and a new connection starts a new history
    f.push(gs::EV_TCP, first, 443, now + 4, aid[0], 0);
    f.flush(now + 4);
    let again = slot_of(&D[0]) == Some(first as u8) && all(first as u8).0.is_some_and(|n| n >= 1);
    // a name that no edge can show any more goes with the hourly sweep; one of today stays
    let late = now + SLOT_IDLE_S + ANS_TTL_S + 1;
    f.note_name(nid[2], NAMES[2], late);
    f.beat(late);
    let old = name_of(nid[0]).is_none() && name_of(nid[2]).is_some();
    let c = crate::actionapi::Ctx { session: None, origin: "", host: "", csrf: "", now_ms: 0 };
    let guard = forget(&c, b"mac=02:00:00:00:00:22").is_err();
    start();
    let pass = there && gone && text && other && quiet && again && old && guard;
    arch_aarch64::_print(format_args!(
        " [P-graphforget] {} — the owner erases one device from the evidence graph: both devices known before={} | walk and explain give nothing for the erased one, nor do its answers, flows and counters={} | its own name is gone and the shared one stays={} | the other device's history is the same to the byte={} | nothing that waited arrives later={} | its next connection starts a new history={} | a name no edge can show goes with the sweep={} | refused without a session={}\n",
        if pass { "PASS" } else { "FAIL" }, there, gone, text, other, quiet, again, old, guard
    ));
    pass
}

/// `[P-graphusers]` (QEMU): one address, two names of it, three devices of which one never connected.
#[cfg(not(feature = "cm5"))]
pub fn users_selftest() -> bool {
    const D: [[u8; 6]; 3] = [[2, 0, 0, 0, 0, 0x31], [2, 0, 0, 0, 0, 0x32], [2, 0, 0, 0, 0, 0x33]];
    const SAID: &[u8] = b"said.example";
    const JOINED: &[u8] = b"joined.example";
    let start = || {
        // SAFETY: as `selftest`: at boot, one core
        unsafe { core::ptr::write_bytes(core::ptr::addr_of_mut!(FEED), 0, 1) };
        let _ = crate::graphhost::forget();
    };
    start();
    let (f, a) = (feed(), Ip::V4([198, 51, 100, 30]));
    let (aid, said, joined) = (addr_id(&a), id(b'n', &[SAID]), id(b'n', &[JOINED]));
    let s = D.map(|d| f.slot(&d, 50).unwrap_or(0));
    f.note_name(said, SAID, 50);
    f.note_name(joined, JOINED, 50);
    // the first two connect, the second over UDP too; the first says the name; the third only asks for it
    f.push(gs::EV_TCP, s[0], 443, 50, aid, 0);
    f.push(gs::EV_TCP, s[1], 443, 51, aid, 0);
    f.push(gs::EV_UDP, s[1], 443, 52, aid, 0);
    f.push(gs::EV_NAME_SAID, s[0], 0, 53, said, aid);
    f.push(gs::EV_NAME_JOINED, s[1], 0, 54, joined, aid);
    f.push(gs::EV_ASKED, s[2], 0, 55, said, 0);
    f.flush(56);
    let mut jb = [0u8; 4096];
    let mut asked = |ip: &Ip, room: usize, want: &[&str]| {
        let mut w = crate::mcstate::JsonBuf::new(&mut jb[..room]);
        crate::graphhost::render_users(&mut w, ip);
        let t = core::str::from_utf8(w.bytes()).unwrap_or("");
        t.starts_with("{\"now_s\":") && t.ends_with('}') && want.iter().all(|p| t.contains(p))
    };
    let both = asked(&a, 4096, &[
        ",\"users\":[{\"device\":0,\"mac\":\"02:00:00:00:00:31\",\"how\":[\"tcp\"],\"first_h\":0,\"last_s\":50,\"count\":1},{\"device\":1,\"mac\":\"02:00:00:00:00:32\",\"how\":[\"tcp\",\"udp\"],\"first_h\":0,\"last_s\":52,\"count\":2}],\"users_total\":2,",
        "\"class\":\"inferred\",\"last_s\":54,\"name\":\"joined.example\",\"users\":[],\"users_total\":0},{",
        "\"class\":\"observed\",\"last_s\":53,\"name\":\"said.example\",\"users\":[{\"device\":2,\"mac\":\"02:00:00:00:00:33\",\"how\":[\"asked\"],",
        "],\"names_total\":2,\"complete\":true}",
    ]);
    let none = asked(&Ip::V4([198, 51, 100, 31]), 4096, &[",\"users\":[],\"users_total\":0,\"names\":[],\"names_total\":0,\"complete\":true}"]);
    // an answer without room for a device says so and is still whole JSON
    let small = asked(&a, 1024, &["\"users\":[],\"users_total\":2,", "\"complete\":false}"]);
    // a fifth name: the four newest are listed, and the answer is not complete
    for (k, n) in [b"n1.example", b"n2.example", b"n3.example"].into_iter().enumerate() {
        f.push(gs::EV_NAME_SAID, s[0], 0, 60 + k as u32, id(b'n', &[&n[..]]), aid);
    }
    f.flush(64);
    let many = asked(&a, 4096, &["\"last_s\":54,", "\"names_total\":5,\"complete\":false}"]) && !asked(&a, 4096, &["\"last_s\":53,"]);
    start();
    let pass = both && none && small && many;
    arch_aarch64::_print(format_args!(
        " [P-graphusers] {} — GET /api/graph/users: the devices that connected to an address and, for each name it was reached under, those that asked for the name, also one that never connected; said and joined told apart={} | an address nobody used is empty and complete={} | cut lists say so and stay whole JSON={} | of five names the four newest={}\n",
        if pass { "PASS" } else { "FAIL" }, both, none, small, many
    ));
    pass
}

/// `[P-graphexplain]` (QEMU): `GET /api/graph/explain`'s join, from a detection's destination to the feed's address id.
/// One built frame goes both ways: through the feed (`Feed::frame`, which hashes the destination `neuro_dp::parse`
/// gives) into the real server, and through `net::eth_ipv4_dst`, which is what `packet::classify` stamps on a
/// detection as `dst`. The route's conversion (`graphhost::det_addr`) must lead to the id the feed stored, and the
/// other byte order must not.
#[cfg(not(feature = "cm5"))]
pub fn explain_selftest() -> bool {
    const D1: [u8; 6] = [2, 0, 0, 0, 0, 0x11];
    const NEW: [u8; 6] = [2, 0, 0, 0, 0, 0x13]; // on the network, and unknown to the graph
    const D2: [u8; 6] = [2, 0, 0, 0, 0, 0x12];
    const A1: [u8; 4] = [198, 51, 100, 7];
    /// Ethernet + IPv4 + TCP SYN to port 8443, no payload (the layout of `selftest`'s `pkt`).
    fn syn(smac: [u8; 6], d: [u8; 4]) -> [u8; 54] {
        let mut b = [0u8; 54];
        b[..6].copy_from_slice(&[2, 0, 0, 0, 0, 0xFE]);
        b[6..12].copy_from_slice(&smac);
        b[12..16].copy_from_slice(&[0x08, 0, 0x45, 0]);
        b[16..18].copy_from_slice(&40u16.to_be_bytes());
        b[23] = 6;
        b[26..30].copy_from_slice(&[192, 0, 2, 10]);
        b[30..34].copy_from_slice(&d);
        b[34..36].copy_from_slice(&40_000u16.to_be_bytes());
        b[36..38].copy_from_slice(&8443u16.to_be_bytes());
        b[46] = 0x50;
        b[47] = 0x02;
        b
    }
    // start from nothing, as `selftest` does
    unsafe { core::ptr::write_bytes(core::ptr::addr_of_mut!(FEED), 0, 1) };
    let _ = crate::graphhost::forget();
    let fr = syn(D1, A1);
    // 1. the ids: the feed's function on the address bytes, and on what the route makes of a detection's `dst`
    let dst = crate::net::eth_ipv4_dst(&fr).unwrap_or(0);
    let want = addr_id(&Ip::V4(A1));
    let ids = dst != 0 && addr_id(&crate::graphhost::det_addr(dst)) == want && addr_id(&Ip::V4(dst.to_le_bytes())) != want;
    // 2. the feed stores device 1's connection; it asked for a name and the connection said it; device 2 connects too
    feed().frame(&fr, true, 100);
    let nid = id(b'n', &[b"example.com"]);
    feed().note_name(nid, b"example.com", 100);
    let slot = slot_of(&D1);
    feed().push(gs::EV_ASKED, slot.unwrap_or(0) as usize, 0, 100, nid, 0);
    feed().push(gs::EV_NAME_SAID, slot.unwrap_or(0) as usize, 0, 100, nid, want);
    feed().frame(&syn(D2, A1), true, 100);
    feed().flush(100);
    let fed = slot.is_some() && slot_of(&D2).is_some() && slot_of(&NEW).is_none() && feed().c.delivered == 4 && feed().c.dropped == 0;
    // 3. the route's answer for a detection of device 1 with that destination
    let mut jb = [0u8; 2048];
    let found = {
        let mut jw = crate::mcstate::JsonBuf::new(&mut jb);
        crate::graphhost::render_explain(&mut jw, 7, Some(&D1), dst);
        let t = core::str::from_utf8(jw.bytes()).unwrap_or("");
        !jw.overflow && t.starts_with("{\"det\":7,\"now_s\":") && t.contains("\"device\":0,\"mac\":\"02:00:00:00:00:11\",\"address\":\"198.51.100.7\",\"total\":3,\"others\":1,\"connections\":[{\"hop\":\"own\",\"kind\":\"tcp\",\"class\":\"observed\"")
            && t.contains("\"port\":8443") && t.contains("\"asked\":[{\"hop\":\"own\",\"kind\":\"asked\"") && t.contains("\"names\":[{\"hop\":\"named_asked\",\"kind\":\"answered\",\"class\":\"observed\"")
            && t.contains("\"name\":\"example.com\",\"asked\":true}") && t.ends_with("],\"served\":3,\"complete\":true}") && !t.contains("\"note\"")
    };
    // 4. nothing held: an address no device connected to, a device without a slot, a detection without a destination
    // nobody looked in the last two: `others` is null, not 0
    const LISTS: &str = "\"connections\":[],\"asked\":[],\"names\":[],\"served\":0,\"complete\":true,\"note\":\"";
    const KEPT: [&str; 2] = ["\"total\":0,\"others\":0,", "no network history kept for this period\"}"];
    const NAMED: [&str; 2] = ["\"total\":0,\"others\":null,", "this detection names no device of this network\"}"];
    let mut nothing = true;
    for (s, d, [counts, note], head) in [(Some(&D1), 0xC633_6408u32, KEPT, "\"address\":\"198.51.100.8\","), (None, dst, NAMED, "\"device\":null,\"mac\":null,\"address\":\"198.51.100.7\","), (Some(&NEW), dst, [NAMED[0], KEPT[1]], "\"device\":null,\"mac\":\"02:00:00:00:00:13\",\"address\":\"198.51.100.7\",")] {
        let mut jw = crate::mcstate::JsonBuf::new(&mut jb);
        crate::graphhost::render_explain(&mut jw, 7, s, d);
        let t = core::str::from_utf8(jw.bytes()).unwrap_or("");
        nothing &= t.contains(head) && t.contains(counts) && t.contains(LISTS) && t.ends_with(note);
    }
    let nothing = nothing && {
        let mut jw = crate::mcstate::JsonBuf::new(&mut jb);
        crate::graphhost::render_explain(&mut jw, 7, Some(&D1), 0);
        let t = core::str::from_utf8(jw.bytes()).unwrap_or("");
        t.contains("\"address\":null,\"total\":0,\"others\":null,") && t.ends_with("\"note\":\"this detection has no IPv4 destination\"}")
    };
    // leave nothing behind
    unsafe { core::ptr::write_bytes(core::ptr::addr_of_mut!(FEED), 0, 1) };
    let _ = crate::graphhost::forget();
    // a lease names the device only if it is older than the detection (one second allowed for whole-second times)
    let covers = crate::mcstate::explain_lease_covers(600, 599_000) && crate::mcstate::explain_lease_covers(600, 600_900) && !crate::mcstate::explain_lease_covers(600, 602_000) && !crate::mcstate::explain_lease_covers(0, 86_400_000);
    let pass = ids && fed && found && nothing && covers;
    arch_aarch64::_print(format_args!(
        " [P-graphexplain] {} — GET /api/graph/explain (ids only, observe-only): a detection's dst (net::eth_ipv4_dst of a frame) through the route's conversion gives the id the feed makes from the same frame's address, the other byte order does not={} | the feed stored that frame's connection, a slot is found by MAC and none is made for an unknown one={} | the answer for that device and address: its connection, the name it asked for, the name the connection said (asked), one other device={} | an address nobody connected to, a device without a slot and a detection without a destination: total 0 and a note={}\n",
        if pass { "PASS" } else { "FAIL" }, ids, fed, found, nothing
    ));
    pass
}

/// The device in a feed slot.
pub fn mac_of(slot: u8) -> Option<[u8; 6]> {
    let f = feed();
    f.used[slot as usize].then(|| f.macs[slot as usize])
}
