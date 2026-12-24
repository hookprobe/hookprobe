// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bluetooth HCI: walk the advertising reports inside an LE Meta event.
//!
//! Layout source: Linux `include/net/bluetooth/hci.h` (`hci_ev_le_advertising_info`,
//! `hci_ev_le_ext_adv_info`, both packed), and for the legacy report the walk in heqk's
//! own `arch-aarch64/src/bt.rs` (`ble_scan`), which runs on CM5. In a legacy report the
//! RSSI byte follows the data and is not part of the struct.
//!
//! The event-type bits of an extended report, its data-status values and the PHY
//! numbers are as defined in Zephyr's `include/zephyr/bluetooth/hci_types.h`
//! (Apache-2.0, read 2026-12-24), where the extended report struct has the same field
//! order. That a host joins a fragmented report by address and advertising set, and
//! drops it when the controller truncates it, follows what Zephyr's
//! `subsys/bluetooth/host/scan.c` does; the limits that keep one sender from holding the
//! joiner are this crate's own. No code from either is here, and none of it was checked
//! against the Bluetooth Core Specification text or a real controller.

/// HCI event code of an LE Meta event.
pub const EV_LE_META: u8 = 0x3E;
/// Subevent: LE Advertising Report (legacy).
pub const SUBEV_ADV_REPORT: u8 = 0x02;
/// Subevent: LE Extended Advertising Report.
pub const SUBEV_EXT_ADV_REPORT: u8 = 0x0D;
/// Data-status bits of an extended report's event type (`LE_EXT_ADV_DATA_STATUS_MASK`).
pub const EXT_DATA_STATUS_MASK: u16 = 0x0060;
/// Event-type bit of an extended report that carries a legacy advertisement.
pub const EXT_EVT_LEGACY: u16 = 1 << 4;
/// Data status: the report holds the whole advertisement.
pub const DATA_COMPLETE: u8 = 0;
/// Data status: a fragment, and the controller will send more.
pub const DATA_PARTIAL: u8 = 1;
/// Data status: the controller cut the data short and will send no more.
pub const DATA_TRUNCATED: u8 = 2;
/// PHY number of the LE Coded PHY, the one long-range advertising uses.
pub const PHY_CODED: u8 = 3;
/// Bytes of advertising data an [`ExtAssembler`] can join. One Remote ID structure is
/// at most 256 bytes; a longer advertisement is dropped.
pub const EXT_JOIN_MAX: usize = 512;
/// Fragmented advertisements an [`ExtAssembler`] joins at the same time.
pub const EXT_CHAINS: usize = 4;
/// Advertisers whose current advertisement is being dropped that it remembers.
pub const EXT_DROPS: usize = 8;
/// The most fragments one advertisement may arrive in.
pub const EXT_MAX_FRAGMENTS: u8 = 32;
/// Default for how long a fragmented report may wait for its next fragment.
pub const EXT_FRAGMENT_TIMEOUT_US: u64 = 200_000;
/// Default for how long a fragmented report may take from its first fragment to its
/// last, however quickly its fragments follow each other.
pub const EXT_CHAIN_TIMEOUT_US: u64 = 1_000_000;
// The five limits above are values chosen here, not ones from a specification.

/// Fixed part of a legacy report before its data: type, address type, address, length.
const LEGACY_FIXED: usize = 9;
/// Fixed part of an extended report before its data.
const EXT_FIXED: usize = 24;

/// One advertising report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvReport<'a> {
    /// From an extended report (subevent 0x0D) rather than a legacy one (0x02).
    pub extended: bool,
    /// The report's event type: 8 bits in a legacy report, 16 in an extended one.
    pub event_type: u16,
    pub addr_type: u8,
    /// Advertiser address, in wire order (least significant byte first).
    pub addr: [u8; 6],
    pub rssi_dbm: i8,
    /// PHY of the primary advertising channel; 0 in a legacy report, which has no such
    /// field.
    pub primary_phy: u8,
    /// PHY of the secondary advertising channel; 0 if none or in a legacy report.
    pub secondary_phy: u8,
    /// Advertising set identifier; `None` in a legacy report.
    pub sid: Option<u8>,
    /// The advertising data: a sequence of `[len][type][data]` structures.
    pub data: &'a [u8],
}

impl AdvReport<'_> {
    /// The data status of the report: [`DATA_COMPLETE`], [`DATA_PARTIAL`] or
    /// [`DATA_TRUNCATED`]. A legacy report is always complete.
    pub fn data_status(&self) -> u8 {
        if self.extended {
            ((self.event_type & EXT_DATA_STATUS_MASK) >> 5) as u8
        } else {
            DATA_COMPLETE
        }
    }

    /// True when the data is whole. A legacy report always is; an extended report is
    /// when its data status is [`DATA_COMPLETE`]. [`ExtAssembler`] joins the others.
    pub fn is_complete(&self) -> bool {
        self.data_status() == DATA_COMPLETE
    }

    /// An extended report that carries a legacy advertisement; such a report is never
    /// fragmented.
    pub fn is_legacy_pdu(&self) -> bool {
        self.extended && self.event_type & EXT_EVT_LEGACY != 0
    }

    /// Received on the LE Coded PHY (Bluetooth 5 long range).
    pub fn on_coded_phy(&self) -> bool {
        self.primary_phy == PHY_CODED
    }
}

/// Iterator over the reports of one LE Meta event. Stops at the first report that does
/// not fit in the event.
#[derive(Debug, Clone)]
pub struct Reports<'a> {
    body: &'a [u8],
    remaining: u8,
    extended: bool,
}

/// Walk the advertising reports of an HCI event.
///
/// `event` starts at the event code: `[0x3E][parameter length][subevent][count]` and
/// then the reports (no H4 packet-type byte in front). The walk is bounded by the
/// event's own parameter length, so stale bytes after it in a reused buffer are never
/// read. Any other event, or another LE subevent, yields nothing.
pub fn le_reports(event: &[u8]) -> Reports<'_> {
    let none = Reports { body: &[], remaining: 0, extended: false };
    if event.len() < 4 || event[0] != EV_LE_META {
        return none;
    }
    let end = core::cmp::min(2 + event[1] as usize, event.len());
    if end < 4 {
        return none;
    }
    let extended = match event[2] {
        SUBEV_ADV_REPORT => false,
        SUBEV_EXT_ADV_REPORT => true,
        _ => return none,
    };
    Reports { body: &event[4..end], remaining: event[3], extended }
}

impl<'a> Iterator for Reports<'a> {
    type Item = AdvReport<'a>;

    fn next(&mut self) -> Option<AdvReport<'a>> {
        if self.remaining == 0 {
            return None;
        }
        let b = self.body;
        let parsed = if self.extended { parse_extended(b) } else { parse_legacy(b) };
        match parsed {
            Some((report, used)) => {
                self.body = &b[used..];
                self.remaining -= 1;
                Some(report)
            }
            None => {
                self.remaining = 0;
                None
            }
        }
    }
}

fn addr_at(b: &[u8], at: usize) -> [u8; 6] {
    let mut a = [0u8; 6];
    a.copy_from_slice(&b[at..at + 6]);
    a
}

fn parse_legacy(b: &[u8]) -> Option<(AdvReport<'_>, usize)> {
    if b.len() < LEGACY_FIXED {
        return None;
    }
    let dlen = b[8] as usize;
    let used = LEGACY_FIXED + dlen + 1; // + the RSSI byte after the data
    if b.len() < used {
        return None;
    }
    let report = AdvReport {
        extended: false,
        event_type: b[0] as u16,
        addr_type: b[1],
        addr: addr_at(b, 2),
        rssi_dbm: b[LEGACY_FIXED + dlen] as i8,
        primary_phy: 0,
        secondary_phy: 0,
        sid: None,
        data: &b[LEGACY_FIXED..LEGACY_FIXED + dlen],
    };
    Some((report, used))
}

fn parse_extended(b: &[u8]) -> Option<(AdvReport<'_>, usize)> {
    if b.len() < EXT_FIXED {
        return None;
    }
    // type(2) addr_type(1) addr(6) primary_phy secondary_phy sid tx_power rssi
    // interval(2) direct_addr_type(1) direct_addr(6) length(1) data
    let dlen = b[23] as usize;
    let used = EXT_FIXED + dlen;
    if b.len() < used {
        return None;
    }
    let report = AdvReport {
        extended: true,
        event_type: u16::from_le_bytes([b[0], b[1]]),
        addr_type: b[2],
        addr: addr_at(b, 3),
        rssi_dbm: b[13] as i8,
        primary_phy: b[9],
        secondary_phy: b[10],
        sid: Some(b[11]),
        data: &b[EXT_FIXED..used],
    };
    Some((report, used))
}

/// What an [`ExtAssembler`] has done so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExtStats {
    /// Fragmented advertisements joined and handed on.
    pub joined: u32,
    /// Dropped because the controller truncated the data.
    pub truncated: u32,
    /// Dropped because the advertisement is longer than [`EXT_JOIN_MAX`] or came in more
    /// than [`EXT_MAX_FRAGMENTS`] fragments.
    pub too_long: u32,
    /// Advertisements given up, part joined, to make room: [`EXT_CHAINS`] were being
    /// joined and another one started. The one begun longest ago goes.
    pub evicted: u32,
    /// Advertisements dropped because a fragment came too late, or the whole took too
    /// long.
    pub timed_out: u32,
    /// Times the list of advertisements being dropped was full and its oldest entry was
    /// forgotten. The last fragment of a forgotten one can pass as a whole report.
    pub forgotten: u32,
}

/// Who a fragment is from: address type, address and advertising set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Advertiser {
    addr_type: u8,
    addr: [u8; 6],
    sid: Option<u8>,
}

impl Advertiser {
    const NONE: Advertiser = Advertiser { addr_type: 0, addr: [0; 6], sid: None };

    fn of(report: &AdvReport<'_>) -> Self {
        Advertiser { addr_type: report.addr_type, addr: report.addr, sid: report.sid }
    }
}

/// One advertisement being joined.
#[derive(Debug, Clone, Copy)]
struct Chain {
    active: bool,
    from: Advertiser,
    first_us: u64,
    last_us: u64,
    fragments: u8,
    len: usize,
    buf: [u8; EXT_JOIN_MAX],
}

impl Chain {
    const EMPTY: Chain = Chain { active: false, from: Advertiser::NONE, first_us: 0, last_us: 0, fragments: 0, len: 0, buf: [0; EXT_JOIN_MAX] };
}

/// An advertiser whose current advertisement is being dropped to its end.
#[derive(Debug, Clone, Copy)]
struct Dropping {
    active: bool,
    from: Advertiser,
    until_us: u64,
}

impl Dropping {
    const EMPTY: Dropping = Dropping { active: false, from: Advertiser::NONE, until_us: 0 };
}

/// Joins the fragments of fragmented extended advertising reports.
///
/// A controller reports a long advertisement as several reports for the same advertiser
/// and advertising set: each but the last marked [`DATA_PARTIAL`]. Up to [`EXT_CHAINS`]
/// such advertisements are joined at the same time, each keyed by its advertiser, so the
/// fragments of different advertisers may be interleaved.
///
/// No sender can hold a place for long. An advertisement is given up when its next
/// fragment is late, when the whole takes too long from its first fragment (a limit its
/// sender cannot push back), when it has too many fragments, when it is too long, or
/// when all places are taken and another advertisement starts: then the one begun
/// longest ago goes. Whatever is given up is dropped **to its end**: the advertiser is
/// remembered until its last fragment has gone by, so that fragment is not handed on as
/// if it were a whole advertisement.
///
/// What it cannot do:
/// - The key is what the report says. A sender that uses another's address and
///   advertising set can spoil that one's fragmented advertisements, and with it a whole
///   extended report of that set. A legacy advertisement never passes through here.
/// - Nothing in a report marks a first fragment. If the first report heard from an
///   advertiser is the middle of an advertisement, what is joined starts in the middle.
/// - A sender with many addresses can make other senders' *fragmented* advertisements
///   lose their place ([`ExtStats::evicted`]), and can fill the list of advertisers being
///   dropped ([`ExtStats::forgotten`]). Both are counted, and neither grows memory.
///
/// No allocation.
#[derive(Debug, Clone)]
pub struct ExtAssembler {
    chains: [Chain; EXT_CHAINS],
    drops: [Dropping; EXT_DROPS],
    gap_us: u64,
    chain_us: u64,
    stats: ExtStats,
}

impl Default for ExtAssembler {
    fn default() -> Self {
        Self::new(EXT_FRAGMENT_TIMEOUT_US, EXT_CHAIN_TIMEOUT_US)
    }
}

impl ExtAssembler {
    /// `gap_us`: how long an advertisement may wait for its next fragment. `chain_us`:
    /// how long it may take from its first fragment to its last.
    pub const fn new(gap_us: u64, chain_us: u64) -> Self {
        ExtAssembler {
            chains: [Chain::EMPTY; EXT_CHAINS],
            drops: [Dropping::EMPTY; EXT_DROPS],
            gap_us,
            chain_us,
            stats: ExtStats { joined: 0, truncated: 0, too_long: 0, evicted: 0, timed_out: 0, forgotten: 0 },
        }
    }

    pub fn stats(&self) -> ExtStats {
        self.stats
    }

    /// Advertisements being joined right now.
    pub fn joining(&self) -> usize {
        self.chains.iter().filter(|c| c.active).count()
    }

    /// Advertisers whose current advertisement is being dropped to its end.
    pub fn dropping(&self) -> usize {
        self.drops.iter().filter(|d| d.active).count()
    }

    /// Remember to drop the rest of `from`'s advertisement, until `until_us`.
    fn drop_rest(&mut self, from: Advertiser, until_us: u64) {
        let at = match self.drops.iter().position(|d| d.active && d.from == from) {
            Some(same) => same,
            None => match self.drops.iter().position(|d| !d.active) {
                Some(free) => free,
                None => {
                    // full: forget the one that would have been forgotten soonest
                    self.stats.forgotten = self.stats.forgotten.saturating_add(1);
                    let mut oldest = 0;
                    for (i, d) in self.drops.iter().enumerate() {
                        if d.until_us < self.drops[oldest].until_us {
                            oldest = i;
                        }
                    }
                    oldest
                }
            },
        };
        self.drops[at] = Dropping { active: true, from, until_us };
    }

    /// Give up what is overdue at `now_us`.
    fn expire(&mut self, now_us: u64) {
        for i in 0..EXT_CHAINS {
            let c = &self.chains[i];
            if !c.active {
                continue;
            }
            let dead_at = core::cmp::min(c.last_us.saturating_add(self.gap_us), c.first_us.saturating_add(self.chain_us));
            if now_us > dead_at {
                let (from, linger_until) = (c.from, dead_at.saturating_add(self.gap_us));
                self.chains[i].active = false;
                self.stats.timed_out = self.stats.timed_out.saturating_add(1);
                // its remaining fragments may still be on their way for a while
                if now_us <= linger_until {
                    self.drop_rest(from, linger_until);
                }
            }
        }
        for d in self.drops.iter_mut() {
            if d.active && now_us > d.until_us {
                d.active = false;
            }
        }
    }

    /// Feed one report, in the order the controller sent it. Returns the whole
    /// advertising data when this report completes one: the report's own data if it was
    /// never fragmented, the joined data if it was. Returns `None` for a fragment that
    /// is kept for later or dropped.
    pub fn push<'s>(&'s mut self, report: &AdvReport<'s>, now_us: u64) -> Option<&'s [u8]> {
        if !report.extended || report.is_legacy_pdu() {
            return Some(report.data);
        }
        self.expire(now_us);
        let from = Advertiser::of(report);
        let status = report.data_status();

        // The rest of an advertisement that was given up: dropped to its last fragment.
        if let Some(d) = self.drops.iter_mut().find(|d| d.active && d.from == from) {
            if status == DATA_PARTIAL {
                d.until_us = now_us.saturating_add(self.gap_us);
            } else {
                d.active = false;
            }
            return None;
        }

        let held = self.chains.iter().position(|c| c.active && c.from == from);
        if status != DATA_COMPLETE && status != DATA_PARTIAL {
            // truncated (or a status value not defined): nothing of it can be used, and
            // the controller sends no more of it
            self.stats.truncated = self.stats.truncated.saturating_add(1);
            if let Some(i) = held {
                self.chains[i].active = false;
            }
            return None;
        }
        let i = match held {
            Some(i) => i,
            None if status == DATA_COMPLETE => return Some(report.data), // never fragmented
            None => match self.chains.iter().position(|c| !c.active) {
                Some(free) => {
                    let c = &mut self.chains[free];
                    c.active = true;
                    c.from = from;
                    c.first_us = now_us;
                    c.fragments = 0;
                    c.len = 0;
                    free
                }
                None => {
                    // all places taken: the advertisement begun longest ago gives way.
                    // A real one is over in a few reports; one that lingers is the one
                    // to lose.
                    let mut oldest = 0;
                    for (k, c) in self.chains.iter().enumerate() {
                        if c.first_us < self.chains[oldest].first_us {
                            oldest = k;
                        }
                    }
                    let gone = self.chains[oldest].from;
                    self.stats.evicted = self.stats.evicted.saturating_add(1);
                    self.drop_rest(gone, now_us.saturating_add(self.gap_us));
                    let c = &mut self.chains[oldest];
                    c.from = from;
                    c.first_us = now_us;
                    c.fragments = 0;
                    c.len = 0;
                    oldest
                }
            },
        };

        let c = &mut self.chains[i];
        if c.fragments >= EXT_MAX_FRAGMENTS || c.len + report.data.len() > EXT_JOIN_MAX {
            c.active = false;
            self.stats.too_long = self.stats.too_long.saturating_add(1);
            if status == DATA_PARTIAL {
                self.drop_rest(from, now_us.saturating_add(self.gap_us));
            }
            return None;
        }
        c.buf[c.len..c.len + report.data.len()].copy_from_slice(report.data);
        c.len += report.data.len();
        c.fragments += 1;
        c.last_us = now_us;
        if status == DATA_PARTIAL {
            return None;
        }
        c.active = false;
        self.stats.joined = self.stats.joined.saturating_add(1);
        let c = &self.chains[i];
        Some(&c.buf[..c.len])
    }
}
