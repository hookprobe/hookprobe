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
//! order. How a host joins a fragmented report — one advertiser at a time, keyed by
//! address and advertising set, dropped when the controller truncates it — follows what
//! Zephyr's `subsys/bluetooth/host/scan.c` does. No code from either is here, and none
//! of it was checked against the Bluetooth Core Specification text or a real controller.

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
/// Default for how long a fragmented report may wait for its next fragment: a value
/// chosen here, not one from a specification.
pub const EXT_FRAGMENT_TIMEOUT_US: u64 = 200_000;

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
    /// Dropped because the advertisement is longer than [`EXT_JOIN_MAX`].
    pub too_long: u32,
    /// Fragments dropped because another advertiser's advertisement was being joined.
    pub interleaved: u32,
    /// Advertisements dropped because the next fragment did not come in time.
    pub timed_out: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chain {
    Idle,
    /// Collecting the fragments of one advertisement.
    Joining,
    /// Dropping the rest of an advertisement that cannot be used.
    Dropping,
}

/// Joins the fragments of a fragmented extended advertising report.
///
/// A controller reports a long advertisement as several reports for the same advertiser
/// and advertising set: each but the last marked [`DATA_PARTIAL`]. This keeps one such
/// advertisement at a time. A fragment from another advertiser that arrives meanwhile
/// is dropped and counted; a whole report from another advertiser passes straight
/// through. No allocation.
#[derive(Debug, Clone)]
pub struct ExtAssembler {
    chain: Chain,
    addr_type: u8,
    addr: [u8; 6],
    sid: Option<u8>,
    last_us: u64,
    len: usize,
    buf: [u8; EXT_JOIN_MAX],
    timeout_us: u64,
    stats: ExtStats,
}

impl Default for ExtAssembler {
    fn default() -> Self {
        Self::new(EXT_FRAGMENT_TIMEOUT_US)
    }
}

impl ExtAssembler {
    /// `timeout_us`: how long an advertisement may wait for its next fragment.
    pub const fn new(timeout_us: u64) -> Self {
        ExtAssembler {
            chain: Chain::Idle,
            addr_type: 0,
            addr: [0; 6],
            sid: None,
            last_us: 0,
            len: 0,
            buf: [0; EXT_JOIN_MAX],
            timeout_us,
            stats: ExtStats { joined: 0, truncated: 0, too_long: 0, interleaved: 0, timed_out: 0 },
        }
    }

    pub fn stats(&self) -> ExtStats {
        self.stats
    }

    /// True while fragments of an advertisement are held.
    pub fn is_joining(&self) -> bool {
        self.chain == Chain::Joining
    }

    fn is_from_held(&self, report: &AdvReport<'_>) -> bool {
        self.chain != Chain::Idle && self.addr_type == report.addr_type && self.addr == report.addr && self.sid == report.sid
    }

    /// Feed one report, in the order the controller sent it. Returns the whole
    /// advertising data when this report completes one: the report's own data if it was
    /// never fragmented, the joined data if it was. Returns `None` for a fragment that
    /// is kept for later or dropped.
    pub fn push<'s>(&'s mut self, report: &AdvReport<'s>, now_us: u64) -> Option<&'s [u8]> {
        // An advertisement whose next fragment is overdue is given up; what may still
        // arrive of it is dropped. A drop that has itself gone stale is forgotten.
        if self.chain != Chain::Idle && now_us.saturating_sub(self.last_us) > self.timeout_us {
            if self.chain == Chain::Joining {
                self.stats.timed_out = self.stats.timed_out.saturating_add(1);
                self.chain = Chain::Dropping;
                self.last_us = now_us;
            } else {
                self.chain = Chain::Idle;
            }
        }

        if !report.extended || report.is_legacy_pdu() {
            return Some(report.data);
        }
        let status = report.data_status();
        let held = self.is_from_held(report);
        if !held && status == DATA_COMPLETE {
            return Some(report.data);
        }
        if !held && self.chain == Chain::Joining {
            self.stats.interleaved = self.stats.interleaved.saturating_add(1);
            return None;
        }
        if status != DATA_COMPLETE && status != DATA_PARTIAL {
            // truncated (or a status value not defined): nothing of it can be used, and
            // the controller sends no more of it
            self.stats.truncated = self.stats.truncated.saturating_add(1);
            if held {
                self.chain = Chain::Idle;
            }
            return None;
        }
        if !held {
            // the first fragment of a new advertisement
            self.chain = Chain::Joining;
            self.addr_type = report.addr_type;
            self.addr = report.addr;
            self.sid = report.sid;
            self.len = 0;
        }
        self.last_us = now_us;
        if self.chain == Chain::Joining && self.len + report.data.len() > EXT_JOIN_MAX {
            self.stats.too_long = self.stats.too_long.saturating_add(1);
            self.chain = Chain::Dropping;
        }
        if self.chain == Chain::Dropping {
            if status == DATA_COMPLETE {
                self.chain = Chain::Idle; // that was its last fragment
            }
            return None;
        }
        self.buf[self.len..self.len + report.data.len()].copy_from_slice(report.data);
        self.len += report.data.len();
        if status == DATA_PARTIAL {
            return None;
        }
        self.chain = Chain::Idle;
        self.stats.joined = self.stats.joined.saturating_add(1);
        Some(&self.buf[..self.len])
    }
}
