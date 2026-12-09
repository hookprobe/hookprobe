// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The bench EL0 HTTP lens server's window and call ABI (kernel `httplens.rs` <-> `el0-httplens`). Bench feature
//! `httplens` only, never shipped.
//!
//! One excursion analyses ONE request (its first TCP segment, as v5 reads it) with `hal::httplens` and returns a
//! fixed record: signature bits, H3 / H4 flags, path hashes and credential-value hashes. Never request bytes: the
//! kernel's windows (`hal::httplens::agg`) keep hashes only.
//!
//! CM5: the window is the THIRD 2 MiB block of the server's private address space (`mmu_cm5::AS_WINDOW`, only with
//! `httplens`), so it overlaps no other server and the shared two blocks stay as they are.

pub const BASE_QEMU: usize = 0xBA00_0000;
pub const BASE_CM5: usize = 0x1_4040_0000;
/// Code + rodata + data + .bss (the compiled patterns live in .bss, ~60 KiB, plus the 25 KiB scratch).
pub const IMAGE_MAX: usize = 0x6_0000;
pub const STACK_OFF: usize = IMAGE_MAX;
/// Compiling a pattern builds its parse tree on the stack, and `Lens::new` returns ~60 KiB by value.
pub const STACK_SIZE: usize = 0x4_0000;
pub const IO_OFF: usize = STACK_OFF + STACK_SIZE;
pub const IO_SIZE: usize = 0x1000;
pub const WINDOW_END: usize = IO_OFF + IO_SIZE;
const _: () = assert!(BASE_CM5 + WINDOW_END <= 0x1_4060_0000, "el0-httplens leaves the third 2 MiB block");

pub const H_MAGIC: usize = 0; // u32 "HQHL"
pub const H_CMD: usize = 4;
pub const H_IN_LEN: usize = 8;
pub const H_STATUS: usize = 12;
pub const H_OUT_LEN: usize = 16;
pub const MAGIC: u32 = u32::from_le_bytes(*b"HQHL");

pub const IN_OFF: usize = 0x40;
/// One TCP payload from a 1500-byte frame (and then some).
pub const IN_MAX: usize = 0x7C0;
pub const OUT_OFF: usize = 0x800;
pub const OUT_MAX: usize = IO_SIZE - OUT_OFF;

/// Analyse one request payload -> `REC_LEN` bytes (`encode` / `decode`).
pub const CMD_REQUEST: u32 = 1;
/// Echo the input (the functional probe).
pub const CMD_NOP_COPY: u32 = 18;

pub const ST_OK: u32 = 0;
/// Not a request, or the patterns did not compile.
pub const ST_NONE: u32 = 1;
pub const ST_BAD_CMD: u32 = 2;
pub const ST_PANIC: u32 = 0xFFFF_FFFF;

/// sigs, tool_ua, sensitive?, ncreds, creds_overflow, 3 pad, path hash, sensitive (lower-cased) path hash, creds.
pub const REC_LEN: usize = 8 + 8 + 8 + 8 * crate::httplens::MAX_CREDS;

#[cfg(any(test, feature = "httplens"))]
pub fn encode(r: &crate::httplens::agg::Req, out: &mut [u8; REC_LEN]) {
    *out = [0; REC_LEN];
    out[0] = r.sigs;
    out[1] = r.tool_ua as u8;
    out[2] = r.sensitive.is_some() as u8;
    out[3] = r.ncreds.min(crate::httplens::MAX_CREDS) as u8;
    out[4] = r.creds_overflow as u8;
    out[8..16].copy_from_slice(&r.path.to_le_bytes());
    out[16..24].copy_from_slice(&r.sensitive.unwrap_or(0).to_le_bytes());
    for i in 0..out[3] as usize {
        out[24 + 8 * i..32 + 8 * i].copy_from_slice(&r.creds[i].to_le_bytes());
    }
}

/// The kernel's side: a record from the server (None = malformed: a count past the table).
#[cfg(any(test, feature = "httplens"))]
pub fn decode(b: &[u8]) -> Option<crate::httplens::agg::Req> {
    if b.len() < REC_LEN || b[3] as usize > crate::httplens::MAX_CREDS || b[1] > 1 || b[2] > 1 || b[4] > 1 {
        return None;
    }
    let u = |o: usize| u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]]);
    let mut r = crate::httplens::agg::Req { sigs: b[0], tool_ua: b[1] == 1, path: u(8), sensitive: (b[2] == 1).then(|| u(16)), ncreds: b[3] as usize, creds_overflow: b[4] == 1, ..Default::default() };
    for i in 0..r.ncreds {
        r.creds[i] = u(24 + 8 * i);
    }
    Some(r)
}

/// What the server computes for one request (shared with the parity tool, so the device and the tool agree).
#[cfg(any(test, feature = "httplens"))]
pub fn analyse(lens: &crate::httplens::Lens, pl: &[u8], sc: &mut crate::httplens::Scratch) -> crate::httplens::agg::Req {
    let r = lens.request(pl, sc);
    let sensitive = r.sensitive.then(|| crate::httplens::hash64_lower(r.path));
    crate::httplens::agg::Req { sigs: r.sigs, tool_ua: r.tool_ua, path: crate::httplens::hash64(&[r.path]), sensitive, creds: r.creds, ncreds: r.ncreds, creds_overflow: r.creds_overflow }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn record_round_trip_and_refusals() {
        let mut r = crate::httplens::agg::Req { sigs: 0x85, tool_ua: true, path: 7, sensitive: Some(9), ncreds: 3, ..Default::default() };
        r.creds[..3].copy_from_slice(&[1, 2, u64::MAX]);
        let mut b = [0u8; REC_LEN];
        encode(&r, &mut b);
        assert_eq!(decode(&b), Some(r));
        b[3] = crate::httplens::MAX_CREDS as u8 + 1;
        assert_eq!(decode(&b), None);
        b[3] = 0;
        b[1] = 2;
        assert_eq!(decode(&b), None);
        assert_eq!(decode(&b[..REC_LEN - 1]), None);
    }
}
