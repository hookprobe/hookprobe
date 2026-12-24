// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bluetooth HCI: walk the advertising reports inside an LE Meta event.
//!
//! Layout source: Linux `include/net/bluetooth/hci.h` (`hci_ev_le_advertising_info`,
//! `hci_ev_le_ext_adv_info`, both packed), and for the legacy report the walk in heqk's
//! own `arch-aarch64/src/bt.rs` (`ble_scan`), which runs on CM5. In a legacy report the
//! RSSI byte follows the data and is not part of the struct.

/// HCI event code of an LE Meta event.
pub const EV_LE_META: u8 = 0x3E;
/// Subevent: LE Advertising Report (legacy).
pub const SUBEV_ADV_REPORT: u8 = 0x02;
/// Subevent: LE Extended Advertising Report.
pub const SUBEV_EXT_ADV_REPORT: u8 = 0x0D;
/// Data-status bits of an extended report's event type (`LE_EXT_ADV_DATA_STATUS_MASK`).
pub const EXT_DATA_STATUS_MASK: u16 = 0x0060;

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
    /// The advertising data: a sequence of `[len][type][data]` structures.
    pub data: &'a [u8],
}

impl AdvReport<'_> {
    /// True when the data is whole. A legacy report always is. An extended report is
    /// whole when its data-status bits are zero; a non-zero status marks a fragment or
    /// truncated data (meaning of the values per the Bluetooth Core Specification, which
    /// was not re-read for this crate). Fragments are not reassembled here.
    pub fn is_complete(&self) -> bool {
        !self.extended || self.event_type & EXT_DATA_STATUS_MASK == 0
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
        data: &b[EXT_FIXED..used],
    };
    Some((report, used))
}
