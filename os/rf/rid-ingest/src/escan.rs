// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Wi-Fi: read one access point's record, with its information elements, out of a
//! Broadcom FullMAC scan result.
//!
//! Layout source: Linux brcmfmac `fwil_types.h` (`brcmf_escan_result_le`,
//! `brcmf_bss_info_le`; neither is packed, so natural alignment applies), cross-checked
//! against the offsets heqk's own `arch-aarch64/src/cyw43.rs` reads on CM5: BSSID at 8,
//! chanspec at 72, RSSI at 78, `ie_offset` at 116, `ie_length` at 120.

/// Bytes of `brcmf_escan_result_le` before its first `brcmf_bss_info_le`.
pub const ESCAN_FIXED: usize = 12;
/// `BRCMF_BSS_INFO_MIN_VERSION`.
pub const BSS_INFO_MIN_VERSION: u32 = 109;
/// `BRCMF_BSS_INFO_MAX_VERSION`.
pub const BSS_INFO_MAX_VERSION: u32 = 112;

/// The end of the `ie_length` field: the least a record must hold, and the lowest
/// offset its elements may start at (the bound `cyw43.rs` applies).
const BSS_INFO_MIN: usize = 124;

/// One scanned BSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bss<'a> {
    pub bssid: [u8; 6],
    /// Raw firmware chanspec (channel, bandwidth, band).
    pub chanspec: u16,
    pub rssi_dbm: i16,
    /// The information elements of the beacon or probe response.
    pub ies: &'a [u8],
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Parse one `brcmf_bss_info_le`. `bi` must hold only bytes that were actually received.
///
/// Refuses a record whose version is outside the range the layout is known for, whose
/// own length exceeds what was received, or whose element range falls outside it.
pub fn bss_from_bss_info(bi: &[u8]) -> Option<Bss<'_>> {
    if bi.len() < BSS_INFO_MIN {
        return None;
    }
    let version = le32(bi, 0);
    if !(BSS_INFO_MIN_VERSION..=BSS_INFO_MAX_VERSION).contains(&version) {
        return None;
    }
    let length = le32(bi, 4) as usize;
    if length < BSS_INFO_MIN || length > bi.len() {
        return None;
    }
    let ie_off = le16(bi, 116) as usize;
    let ie_len = le32(bi, 120) as usize;
    if ie_off < BSS_INFO_MIN || ie_off.checked_add(ie_len)? > length {
        return None;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&bi[8..14]);
    Some(Bss {
        bssid,
        chanspec: le16(bi, 72),
        rssi_dbm: le16(bi, 78) as i16,
        ies: &bi[ie_off..ie_off + ie_len],
    })
}

/// The network name in one `brcmf_bss_info_le`: its length in byte 18, taken as at most
/// 32, and its bytes from byte 19. Those are the offsets, and the cut at 32, of heqk's
/// own `arch-aarch64/src/cyw43.rs` on CM5. `None` for a record [`bss_from_bss_info`]
/// refuses. A network that hides its name gives an empty one.
pub fn name_from_bss_info(bi: &[u8]) -> Option<&[u8]> {
    bss_from_bss_info(bi)?;
    let len = bi[18].min(32) as usize;
    Some(&bi[19..19 + len])
}

/// [`name_from_bss_info`] for the first BSS of a `brcmf_escan_result_le`.
pub fn name_from_escan_result(er: &[u8]) -> Option<&[u8]> {
    bss_from_escan_result(er)?;
    name_from_bss_info(&er[ESCAN_FIXED..])
}

/// Parse the first BSS of a `brcmf_escan_result_le` — the payload of a partial
/// `WLC_E_ESCAN_RESULT` event, after the event header. `er` must hold only bytes that
/// were actually received. A result that announces no BSS yields nothing.
pub fn bss_from_escan_result(er: &[u8]) -> Option<Bss<'_>> {
    if er.len() < ESCAN_FIXED || le16(er, 10) == 0 {
        return None;
    }
    bss_from_bss_info(&er[ESCAN_FIXED..])
}
