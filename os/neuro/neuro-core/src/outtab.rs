// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What a server on the internet started by itself, and what allowed it (ADR 0089 Amendment A8).
//!
//! A home's graph begins at a device of the home. A server has strangers for sources, without limit, so nothing that
//! comes in is here: only connections that the machine itself began. heqk begins very few (the time, the owner's alert
//! hook, its address), and each has a setting or a part of heqk behind it. That is told first, as a **declaration**. So
//! nothing has to be learned: a start with a declaration is expected, any other is **odd**, from the first one on.
//!
//! Rules:
//! - It observes. It blocks nothing and raises no alert (ADR 0023, D10).
//! - Numbers only, as in `graphtab`: the kernel chooses an id for an address and keeps the address.
//! - A declaration names one address, one port and one protocol. There is no "any address": it would hide what it should show.
//! - It names the session that made the setting and where that session had signed in, or 0 and 0 for a part of heqk. Both
//!   are copied, because `accesstab` forgets a session long before a setting ends.
//! - No place for a declaration: it is refused and counted, and what it would have allowed is shown as odd. Never the other way.
//! - Expected and odd starts have places of their own, so neither pushes out the other. **The first `ODD_FIRST` odd ones
//!   stay** for the window: whoever takes over a server cannot push out how it began by making noise after it.
//! - At one address, the fifth odd port and every one after it share one record with port 0 ("several ports").

pub const DECLS: usize = 32;
pub const EXPECTED: usize = 64;
pub const ODD_FIRST: usize = 32;
pub const ODD: usize = 64;
/// Odd ports of one address and protocol that have a record each.
pub const PORTS: usize = 4;

/// What a declared connection is for: a closed list. 0 stands on an odd start only.
pub const P_TIME: u8 = 1; // the clock
pub const P_ADDRESS: u8 = 2; // the machine's own address (DHCP)
pub const P_ALERT: u8 = 3; // the owner's alert hook
pub const P_LOG: u8 = 4; // the owner's log server
pub const P_UPDATE: u8 = 5; // heqk, its lists
pub const P_PROGRAM: u8 = 6; // an installed program with a right to it (ADR 0095; none has one today)

/// A protocol number that no IP packet on the wire has with us: a frame left that could not be read (`outstart`).
pub const UNREAD: u8 = 255;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// 40 bytes. `purpose == 0` is an empty place.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Decl {
    pub addr: u64,
    /// Who made the setting, and from where that session had signed in. 0: a part of heqk, or not known any more.
    pub session: u64,
    pub source: u64,
    pub since: u32,
    /// 0 while it is in force.
    pub until: u32,
    pub port: u16,
    pub proto: u8,
    pub purpose: u8,
}

/// One destination that the machine began connections to. `purpose == 0`: nothing had allowed it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Out {
    /// 0 only with `UNREAD`.
    pub addr: u64,
    pub session: u64,
    pub source: u64,
    pub first: u32,
    pub last: u32,
    /// Starts, saturating. A packet sent again counts again: it is how often it was tried, not how often it was answered.
    pub count: u32,
    /// 0 with TCP and UDP: several ports.
    pub port: u16,
    pub proto: u8,
    pub purpose: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutCounters {
    pub bad: u32,
    /// Declarations that found no place.
    pub decl_refused: u32,
    /// Odd starts, also those whose record is gone.
    pub odd: u32,
    /// Records pushed out.
    pub odd_out: u32,
    pub expected_out: u32,
}

/// All-zero bytes are an empty table.
pub struct OutTab {
    decls: [Decl; DECLS],
    expected: [Out; EXPECTED],
    odd: [Out; ODD],
    pub c: OutCounters,
}

const NO_DECL: Decl = Decl { addr: 0, session: 0, source: 0, since: 0, until: 0, port: 0, proto: 0, purpose: 0 };
const NO_OUT: Out = Out { addr: 0, session: 0, source: 0, first: 0, last: 0, count: 0, port: 0, proto: 0, purpose: 0 };

impl OutTab {
    pub const fn zeroed() -> Self {
        OutTab { decls: [NO_DECL; DECLS], expected: [NO_OUT; EXPECTED], odd: [NO_OUT; ODD], c: OutCounters { bad: 0, decl_refused: 0, odd: 0, odd_out: 0, expected_out: 0 } }
    }

    pub fn clear(&mut self) {
        *self = Self::zeroed();
    }

    /// The declarations, those that have ended too.
    pub fn decls(&self) -> impl Iterator<Item = &Decl> + '_ {
        self.decls.iter().filter(|d| d.purpose != 0)
    }

    /// The odd ones first, in the order they came.
    pub fn outs(&self) -> impl Iterator<Item = &Out> + '_ {
        self.odd.iter().chain(&self.expected).filter(|o| o.count != 0)
    }

    fn bad(&mut self) -> bool {
        self.c.bad = self.c.bad.wrapping_add(1);
        false
    }

    /// Something is allowed from now on. Before its first connection, or that one is odd. The same one again changes nothing.
    pub fn declare(&mut self, d: Decl) -> bool {
        let l4 = matches!(d.proto, TCP | UDP);
        if d.addr == 0 || d.until != 0 || !matches!(d.purpose, P_TIME..=P_PROGRAM) || l4 == (d.port == 0) || d.proto == UNREAD || (d.session == 0 && d.source != 0) {
            return self.bad();
        }
        if self.decls.iter().any(|x| x.purpose != 0 && x.until == 0 && (x.addr, x.port, x.proto, x.purpose, x.session) == (d.addr, d.port, d.proto, d.purpose, d.session)) {
            return true;
        }
        // a free place, else the one that ended first; one in force is never pushed out
        let at = self.decls.iter().position(|x| x.purpose == 0).or_else(|| (0..DECLS).filter(|&i| self.decls[i].until != 0).min_by_key(|&i| self.decls[i].until));
        match at {
            Some(i) => self.decls[i] = d,
            None => self.c.decl_refused = self.c.decl_refused.wrapping_add(1),
        }
        at.is_some()
    }

    /// It is not allowed any more: every declaration of this purpose at this place, whoever made it. `false`: there was none.
    pub fn withdraw(&mut self, purpose: u8, proto: u8, addr: u64, port: u16, ts: u32) -> bool {
        let mut any = false;
        for d in self.decls.iter_mut().filter(|d| d.purpose == purpose && purpose != 0 && d.until == 0 && (d.proto, d.addr, d.port) == (proto, addr, port)) {
            d.until = ts.max(1);
            any = true;
        }
        any || self.bad()
    }

    /// The machine began a connection (`outstart::start`).
    pub fn started(&mut self, proto: u8, addr: u64, port: u16, ts: u32) -> bool {
        if (addr == 0) != (proto == UNREAD) || (port != 0 && !matches!(proto, TCP | UDP)) {
            return self.bad();
        }
        // the newest in force: the setting as it stands now
        let why = self.decls.iter().filter(|d| d.purpose != 0 && d.until == 0 && (d.proto, d.addr, d.port) == (proto, addr, port)).max_by_key(|d| d.since).copied();
        let n = match why {
            Some(d) => Out { addr, session: d.session, source: d.source, first: ts, last: ts, count: 1, port, proto, purpose: d.purpose },
            None => {
                self.c.odd = self.c.odd.wrapping_add(1);
                Out { addr, first: ts, last: ts, count: 1, port: self.odd_port(proto, addr, port), proto, ..NO_OUT }
            }
        };
        let (tab, stay, gone): (&mut [Out], usize, &mut u32) =
            if why.is_some() { (&mut self.expected, 0, &mut self.c.expected_out) } else { (&mut self.odd, ODD_FIRST, &mut self.c.odd_out) };
        let key = |o: &Out| (o.addr, o.port, o.proto, o.purpose, o.session, o.source);
        if let Some(o) = tab.iter_mut().find(|o| o.count != 0 && key(o) == key(&n)) {
            o.count = o.count.saturating_add(1);
            o.first = o.first.min(ts);
            o.last = o.last.max(ts);
            return true;
        }
        let at = match tab.iter().position(|o| o.count == 0) {
            Some(i) => i,
            None => {
                *gone = gone.wrapping_add(1);
                (stay..tab.len()).min_by_key(|&i| tab[i].last).unwrap_or(stay)
            }
        };
        tab[at] = n;
        true
    }

    /// The port under which an odd start is kept: its own, or 0 when this address has enough of them.
    fn odd_port(&self, proto: u8, addr: u64, port: u16) -> u16 {
        let at = || self.odd.iter().filter(|o| o.count != 0 && (o.proto, o.addr) == (proto, addr) && o.port != 0);
        if at().any(|o| o.port == port) || at().count() < PORTS {
            port
        } else {
            0
        }
    }

    /// Forget what was not seen for `window_s`, and declarations that ended so long ago. The odd ones move up, so the places that stay
    /// are filled in the order they came.
    pub fn sweep(&mut self, now: u32, window_s: u32) {
        let old = |t: u32| now.saturating_sub(t) >= window_s;
        for d in self.decls.iter_mut().filter(|d| d.until != 0 && old(d.until)) {
            *d = NO_DECL;
        }
        for o in self.expected.iter_mut().filter(|o| old(o.last)) {
            *o = NO_OUT;
        }
        let mut n = 0;
        for i in 0..ODD {
            let o = self.odd[i];
            if o.count != 0 && !old(o.last) {
                self.odd[n] = o;
                n += 1;
            }
        }
        self.odd[n..].fill(NO_OUT);
    }
}
