// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The evidence graph of a server on the internet (ADR 0089 Amendment A8): `outtab` (what the machine began by itself) and
//! `accesstab` (who signed in, and from where), and the commands around them. It is what `graphsrv` is for a home, without
//! devices, names and traffic. **No visitor is in it:** it has no command that takes an incoming connection.
//!
//! **PROPOSED, version 0.** Its shell is `el0-graph` with the feature `server`: the window and the IO region are those of the home's, the magic
//! is another. No kernel hosts it yet and no image holds it. Safe code, tested on the host.
//! It observes; it has no command that decides anything (ADR 0023, C9).
//!
//! The IO header, the statuses and the two access commands are those of `graphsrv`. The rest:
//! - `CMD_OUT_EVENTS` IN = n x 40-byte records `[what u8][purpose u8][proto u8][0 u8][port u16][0 u16][ts u32][0 u32][addr u64]
//!   [session u64][source u64]`, `what` one of `W_*`. OUT = nothing. A bad record is refused and counted, the good ones are
//!   applied. **Only the kernel sends it.** `W_DECLARE` has to come before the connection it allows.
//! - `CMD_OUT` IN = `[which u8][0; 3][skip u32]`, `which` 0: the starts, the odd ones first; 1: the declarations.
//!   OUT = `[total u32][next u32][bad u32][declarations refused u32][odd starts u32][odd records out u32][expected records out u32][0 u32]`, then
//!   48-byte records `[addr u64][session u64][source u64][first u32][last u32][count u32][port u16][proto u8][purpose u8][class u8][0; 7]`.
//!   Of a declaration `first` is when it began and `last` when it ended (0: in force), and `count` is 0.
//! - `CMD_SWEEP` and `CMD_RESET` as in `graphsrv`. After a reset or a restart the kernel sends what is in force once more, and the living
//!   sessions. A start that came between is odd: that is why the declarations go first.
//!
//! Class (D2 rule 1, given here and never taken from a record): a declaration is `Declared`, a start is `Observed`. That a start is odd is no
//! class and no suspicion with a number. It says: no setting and no part of heqk had named this place.

use crate::accesstab::AccessTab;
use crate::graphsrv::{access_asked, access_events, access_page, le16, le32, le64};
use crate::graphsrv::{ACCESS_HDR, CMD_ACCESS, CMD_ACCESS_EVENTS, CMD_RESET, CMD_SWEEP, ST_BAD_CMD, ST_BAD_INPUT, ST_OK};
use crate::graphtab::{CLASS_DECLARED, CLASS_OBSERVED};
use crate::outtab::{Decl, Out, OutTab};

/// Not the home's: a kernel that talks to the wrong one of the two gets `ST_BAD_CMD`.
pub const MAGIC: u32 = u32::from_le_bytes(*b"HQSG");
pub const ABI_MAJOR: u16 = 0;
pub const ABI_MINOR: u16 = 1;
pub const ABI_WORD: u32 = (ABI_MAJOR as u32) << 16 | ABI_MINOR as u32;

pub const CMD_OUT_EVENTS: u32 = 32;
pub const CMD_OUT: u32 = 33;

pub const W_STARTED: u8 = 1;
pub const W_DECLARE: u8 = 2;
pub const W_WITHDRAW: u8 = 3;

pub const OUT_EV: usize = 40;
pub const OUT_ASK: usize = 8;
pub const OUT_HDR: usize = 32;
pub const OUT_REC: usize = 48;

/// Seven days, as at home.
pub const WINDOW_S: u32 = 7 * 86_400;

/// All-zero bytes are an empty graph.
pub struct ServerGraph {
    pub out: OutTab,
    pub access: AccessTab,
}
// 24 KiB: a fortieth of the graph of a home
const _: () = assert!(core::mem::size_of::<ServerGraph>() <= 24 * 1024);

impl ServerGraph {
    pub const fn zeroed() -> Self {
        ServerGraph { out: OutTab::zeroed(), access: AccessTab::zeroed() }
    }

    /// One command. Returns the status and the bytes written to `out`.
    pub fn run(&mut self, cmd: u32, inb: &[u8], out: &mut [u8]) -> (u32, usize) {
        match cmd {
            CMD_OUT_EVENTS => (self.events(inb), 0),
            CMD_OUT if inb.len() == OUT_ASK && inb[0] <= 1 && inb[1..4] == [0; 3] && out.len() >= OUT_HDR => (ST_OK, self.page(inb[0] == 1, le32(&inb[4..]), out)),
            CMD_ACCESS_EVENTS => (access_events(&mut self.access, inb), 0),
            CMD_ACCESS if access_asked(inb) && out.len() >= ACCESS_HDR => (ST_OK, access_page(&self.access, inb, out)),
            CMD_SWEEP if inb.len() == 4 => {
                self.out.sweep(le32(inb), WINDOW_S);
                self.access.sweep(le32(inb), WINDOW_S);
                (ST_OK, 0)
            }
            CMD_RESET if inb.is_empty() => {
                self.out.clear();
                self.access.clear();
                (ST_OK, 0)
            }
            CMD_OUT | CMD_ACCESS | CMD_SWEEP | CMD_RESET => (ST_BAD_INPUT, 0),
            _ => (ST_BAD_CMD, 0),
        }
    }

    fn events(&mut self, inb: &[u8]) -> u32 {
        let (recs, rest) = inb.as_chunks::<OUT_EV>();
        let mut bad = !rest.is_empty();
        for r in recs {
            let (purpose, proto, port, ts, addr) = (r[1], r[2], le16(&r[4..]), le32(&r[8..]), le64(&r[16..]));
            let (session, source) = (le64(&r[24..]), le64(&r[32..]));
            let who = session != 0 || source != 0;
            let done = match r[0] {
                _ if r[3] != 0 || r[6..8] != [0; 2] || r[12..16] != [0; 4] => None,
                W_STARTED if purpose == 0 && !who => Some(self.out.started(proto, addr, port, ts)),
                W_DECLARE => Some(self.out.declare(Decl { addr, session, source, since: ts, until: 0, port, proto, purpose })),
                W_WITHDRAW if !who => Some(self.out.withdraw(purpose, proto, addr, port, ts)),
                _ => None,
            };
            if done.is_none() {
                self.out.c.bad = self.out.c.bad.wrapping_add(1);
            }
            bad |= done != Some(true);
        }
        if bad { ST_BAD_INPUT } else { ST_OK }
    }

    fn page(&self, decls: bool, skip: u32, out: &mut [u8]) -> usize {
        let (hdr, body) = out.split_at_mut(OUT_HDR);
        let mut room = body.as_chunks_mut::<OUT_REC>().0.iter_mut();
        let (mut total, mut put) = (0u32, 0u32);
        let mut one = |o: &Out, class: u8| {
            if total >= skip {
                if let Some(b) = room.next() {
                    *b = encode_rec(o, class);
                    put += 1;
                }
            }
            total += 1;
        };
        if decls {
            for d in self.out.decls() {
                one(&Out { addr: d.addr, session: d.session, source: d.source, first: d.since, last: d.until, count: 0, port: d.port, proto: d.proto, purpose: d.purpose }, CLASS_DECLARED);
            }
        } else {
            for o in self.out.outs() {
                one(o, CLASS_OBSERVED);
            }
        }
        let c = self.out.c;
        for (b, v) in hdr.as_chunks_mut::<4>().0.iter_mut().zip([total, skip.min(total) + put, c.bad, c.decl_refused, c.odd, c.odd_out, c.expected_out, 0]) {
            *b = v.to_le_bytes();
        }
        OUT_HDR + put as usize * OUT_REC
    }
}

fn encode_rec(o: &Out, class: u8) -> [u8; OUT_REC] {
    let mut b = [0u8; OUT_REC];
    b[0..8].copy_from_slice(&o.addr.to_le_bytes());
    b[8..16].copy_from_slice(&o.session.to_le_bytes());
    b[16..24].copy_from_slice(&o.source.to_le_bytes());
    b[24..28].copy_from_slice(&o.first.to_le_bytes());
    b[28..32].copy_from_slice(&o.last.to_le_bytes());
    b[32..36].copy_from_slice(&o.count.to_le_bytes());
    b[36..38].copy_from_slice(&o.port.to_le_bytes());
    b[38..41].copy_from_slice(&[o.proto, o.purpose, class]);
    b
}

/// One record of `CMD_OUT`, with its class (the kernel side: what the server returns is untrusted).
pub fn decode_out(b: &[u8]) -> Option<(Out, u8)> {
    if b.len() != OUT_REC || b[41..] != [0; 7] {
        return None;
    }
    let o = Out { addr: le64(b), session: le64(&b[8..]), source: le64(&b[16..]), first: le32(&b[24..]), last: le32(&b[28..]), count: le32(&b[32..]), port: le16(&b[36..]), proto: b[38], purpose: b[39] };
    let ok = match b[40] {
        CLASS_DECLARED => o.count == 0 && o.purpose != 0,
        CLASS_OBSERVED => o.count != 0 && o.first <= o.last && (o.purpose != 0 || (o.session, o.source) == (0, 0)),
        _ => false,
    };
    (ok && o.purpose <= crate::outtab::P_PROGRAM).then_some((o, b[40]))
}

/// One record of `CMD_OUT_EVENTS`. `who`: the session that made the setting and where it had signed in, with `W_DECLARE` only.
pub fn encode_out_event(what: u8, purpose: u8, proto: u8, addr: u64, port: u16, ts: u32, who: (u64, u64)) -> [u8; OUT_EV] {
    let mut b = [0u8; OUT_EV];
    b[..3].copy_from_slice(&[what, purpose, proto]);
    b[4..6].copy_from_slice(&port.to_le_bytes());
    b[8..12].copy_from_slice(&ts.to_le_bytes());
    b[16..24].copy_from_slice(&addr.to_le_bytes());
    b[24..32].copy_from_slice(&who.0.to_le_bytes());
    b[32..40].copy_from_slice(&who.1.to_le_bytes());
    b
}
