// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Per-station link quality from the firmware's `sta_info` reply (ARI D5 `link_quality`, assumption A6).
//!
//! The layout is `sta_info_t` from bcmdhd `wlioctl.h` ($Id 609280): natural alignment (not packed), `wl_rateset_t`
//! 20 B (`uint32 count; uint8 rates[WL_MAXRATES_IN_SET = 16]`), `WL_STA_ANT_MAX` = 4. Version 4 is 200 bytes. The
//! offsets below were checked against a CYW43455 7.45.265 reply on CM5 metal (2026-11-29): len 200 exactly, AID
//! 0xc001, tx_rate 325 000 kbps (VHT80 1 stream MCS9 short-GI on 36/80), RSSI −53 dBm. The reply comes from the radio
//! firmware, so it is untrusted input: every read is bounded by the reply length AND the struct length the reply
//! states, and a version other than 4 or a short reply decodes to None (never a guess).

/// `sta_info_t` version this decoder knows (WL_STA_VER 4).
pub const VER: u16 = 4;
/// The version-4 struct length (OFFSETOF(sta_info_t, tx_rate_fallback) + 4).
pub const LEN_V4: usize = 200;

/// Station flag: associated (WL_STA_ASSOC).
pub const F_ASSOC: u32 = 0x10;
/// Station flag: authorized (WL_STA_AUTHO).
pub const F_AUTHO: u32 = 0x20;
/// Station flag: in power save, from the AP's view (WL_STA_PS).
pub const F_PS: u32 = 0x100;

/// What ARI reads per station.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StaLink {
    pub flags: u32,
    pub ea: [u8; 6],
    /// Seconds since data was last received from the station.
    pub idle_s: u32,
    /// Seconds since it associated.
    pub assoc_s: u32,
    /// Rate of the last transmitted / last received frame, kbps.
    pub tx_rate_kbps: u32,
    pub rx_rate_kbps: u32,
    /// The lowest fallback TX rate, kbps.
    pub tx_rate_fallback_kbps: u32,
    /// Average RSSI of data frames, antenna 0 (dBm; 0 = not reported).
    pub rssi_dbm: i8,
    pub aid: u16,
    /// User frames sent successfully / their retries / failed / retry exhausted.
    pub tx_total: u32,
    pub tx_retries: u32,
    pub tx_failures: u32,
    pub tx_retry_exhausted: u32,
    pub rx_ucast: u32,
    pub rx_retried: u32,
}

impl StaLink {
    /// Retries per 100 user frames sent (0 with nothing sent).
    pub fn retry_pct(&self) -> u32 {
        if self.tx_total == 0 {
            0
        } else {
            ((self.tx_retries as u64 * 100) / self.tx_total as u64).min(u32::MAX as u64) as u32
        }
    }
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Decode a version-4 `sta_info` reply. None = not version 4, or shorter than 200 bytes (as received or as stated).
pub fn decode(b: &[u8]) -> Option<StaLink> {
    if b.len() < LEN_V4 || u16_at(b, 0) != VER || (u16_at(b, 2) as usize) < LEN_V4 {
        return None;
    }
    let mut ea = [0u8; 6];
    ea.copy_from_slice(&b[16..22]);
    Some(StaLink {
        flags: u32_at(b, 8),
        ea,
        idle_s: u32_at(b, 12),
        assoc_s: u32_at(b, 44),
        tx_failures: u32_at(b, 56),
        rx_ucast: u32_at(b, 60),
        tx_rate_kbps: u32_at(b, 68),
        rx_rate_kbps: u32_at(b, 72),
        rssi_dbm: b[144] as i8,
        aid: u16_at(b, 152),
        tx_retry_exhausted: u32_at(b, 164),
        tx_total: u32_at(b, 172),
        tx_retries: u32_at(b, 176),
        rx_retried: u32_at(b, 192),
        tx_rate_fallback_kbps: u32_at(b, 196),
    })
}

/// The CM5 metal reply (CYW43455 7.45.265, bench Pi 4 on 36/80, 2026-11-29) — the decoder's reference vector.
pub const METAL_V4: [u8; LEN_V4] = [
    0x04, 0x00, 0xc8, 0x00, 0x11, 0x11, 0x00, 0x00, 0x3b, 0xe1, 0x12, 0x00, 0x07, 0x00, 0x00, 0x00, 0xdc, 0xa6, 0x32, 0xa4,
    0xb6, 0x88, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x54, 0x00, 0x00, 0x00, 0xe8, 0x03, 0x00, 0x00, 0x4c, 0x0b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x73, 0x11, 0x00, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x88, 0xf5, 0x04, 0x00, 0xc0, 0x5d, 0x00, 0x00, 0x95, 0x11, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x50, 0x0b, 0x00, 0x00, 0x9e, 0x11, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x96, 0x0d, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x7e, 0x17, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x94, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xf8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xf5, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0xbe, 0x21, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xcb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xc0, 0x63, 0x00, 0x43, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x49, 0x0b, 0x00, 0x00, 0x66, 0x00, 0x00, 0x00,
    0x0b, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xdc, 0x7c, 0x01, 0x00,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metal_vector_decodes() {
        let s = decode(&METAL_V4).expect("v4");
        assert_eq!(s.ea, [0xdc, 0xa6, 0x32, 0xa4, 0xb6, 0x88]);
        assert_eq!(s.flags, 0x0012_e13b);
        assert!(s.flags & F_ASSOC != 0 && s.flags & F_AUTHO != 0);
        assert_eq!((s.idle_s, s.assoc_s, s.aid), (7, 84, 0xc001));
        assert_eq!((s.tx_rate_kbps, s.rx_rate_kbps, s.tx_rate_fallback_kbps), (325_000, 24_000, 97_500));
        assert_eq!(s.rssi_dbm, -53);
        assert_eq!((s.tx_total, s.tx_retries, s.tx_failures, s.tx_retry_exhausted), (2889, 102, 0, 0));
        assert_eq!(s.retry_pct(), 3);
    }

    #[test]
    fn refuses_other_versions_and_short_replies() {
        let mut b = METAL_V4;
        b[0] = 3;
        assert_eq!(decode(&b), None);
        let mut b = METAL_V4;
        b[2] = 168; // states a shorter struct
        assert_eq!(decode(&b), None);
        assert_eq!(decode(&METAL_V4[..199]), None);
        assert_eq!(decode(&[]), None);
        // a longer reply (a later firmware appending fields) still decodes the v4 prefix
        let mut long = [0u8; 256];
        long[..LEN_V4].copy_from_slice(&METAL_V4);
        assert_eq!(decode(&long), decode(&METAL_V4));
    }
}
