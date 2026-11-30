// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! #160: the ARI calibration history (ADR 0073). A small ring in the DataVolume `AriLog` region (16 sectors) holds
//! the driver's recent decision/outcome records across reboots, so ARI does not relearn the radio environment on
//! every boot. The payload codec (CalRecord) belongs to the ARI driver; this module only stores opaque records.
//!
//! Record (one sector): `HQARI1\0\0 | seq LE64 | len LE16 | payload (<= PAYLOAD_MAX) | zero pad | MAC (32 B @ 480)`.
//! MAC = HMAC-SHA256(key, sector[..480]) with a device-bound key = HKDF(SRK, "HQ-ari-log-v1"), so a record written
//! by anything that does not hold the SRK (a raw eMMC edit, another unit's image) is ignored. A record lives in
//! slot `seq % 16` and is accepted only there, so a valid record copied into another slot is refused too.
//! The newest valid record wins; a torn or forged sector is skipped. Restoring an older genuine sector image is
//! not detected (no monotonic anchor): this is calibration hint data, every ARI decision is still bounded by the
//! regulatory country, CsaScope and the DFS rules, so a stale history can only make ARI choose less well.
//!
//! No SRK (QEMU, unprovisioned OTP) = no key = no history: `append` returns false and `for_each` sees nothing.
//! Factory reset zeroes the region (factoryreset.rs step 2c).

use hal::BlockDev;

const MAGIC: &[u8; 8] = b"HQARI1\0\0";
/// Slots in the ring (= the `AriLog` region size in sectors).
pub const SLOTS: u64 = crate::datavol::ARI_LOG.1;
const MAC_OFF: usize = 480;
const HDR: usize = 18;
/// Largest payload one record carries (the driver packs 10 x 44-byte CalRecords = 440).
pub const PAYLOAD_MAX: usize = MAC_OFF - HDR;

/// The device-bound record key.
pub fn key_from_srk(srk: &[u8; 32]) -> [u8; 32] {
    let prk = boot_abi::kdf::hkdf_extract(b"HQ-ari-log-v1", srk);
    boot_abi::kdf::hkdf_expand32(&prk, b"ari-log")
}

fn encode(key: &[u8; 32], seq: u64, payload: &[u8]) -> Option<[u8; 512]> {
    if payload.len() > PAYLOAD_MAX {
        return None;
    }
    let mut s = [0u8; 512];
    s[..8].copy_from_slice(MAGIC);
    s[8..16].copy_from_slice(&seq.to_le_bytes());
    s[16..18].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    s[HDR..HDR + payload.len()].copy_from_slice(payload);
    let m = boot_abi::kdf::hmac_sha256(key, &s[..MAC_OFF]);
    s[MAC_OFF..].copy_from_slice(&m);
    Some(s)
}

/// (seq, payload length) of a genuine record that belongs in `slot`.
fn decode(key: &[u8; 32], slot: u64, s: &[u8; 512]) -> Option<(u64, usize)> {
    if &s[..8] != MAGIC {
        return None;
    }
    let m = boot_abi::kdf::hmac_sha256(key, &s[..MAC_OFF]);
    // constant-time compare: the MAC is the only thing standing between a raw sector and the driver
    let mut d = 0u8;
    for i in 0..32 {
        d |= m[i] ^ s[MAC_OFF + i];
    }
    let seq = u64::from_le_bytes(s[8..16].try_into().unwrap());
    let len = u16::from_le_bytes([s[16], s[17]]) as usize;
    (d == 0 && seq != 0 && seq % SLOTS == slot && len <= PAYLOAD_MAX).then_some((seq, len))
}

/// The highest genuine seq in the ring at `lo` (0 = empty). Err = no sector could be read.
pub fn head<D: BlockDev + ?Sized>(d: &D, lo: u64, key: &[u8; 32]) -> Result<u64, ()> {
    let (mut best, mut read_any) = (0u64, false);
    for slot in 0..SLOTS {
        let mut s = [0u8; 512];
        if d.read_block(lo + slot, &mut s).is_ok() {
            read_any = true;
            if let Some((q, _)) = decode(key, slot, &s) {
                best = best.max(q);
            }
        }
    }
    if read_any { Ok(best) } else { Err(()) }
}

/// Append one record (seq = head + 1, overwriting the oldest slot) and read it back. False = not durable.
pub fn append_to<D: BlockDev + ?Sized>(d: &mut D, lo: u64, key: &[u8; 32], payload: &[u8]) -> bool {
    let Ok(h) = head(d, lo, key) else { return false };
    let Some(seq) = h.checked_add(1) else { return false };
    let Some(s) = encode(key, seq, payload) else { return false };
    let slot = seq % SLOTS;
    if d.write_block(lo + slot, &s).is_err() {
        return false;
    }
    let mut r = [0u8; 512];
    d.read_block(lo + slot, &mut r).is_ok() && r == s
}

/// Every genuine record still in the ring, oldest first: `f(seq, payload)`. Only the last `SLOTS` seqs below the
/// head count, so a leftover from before a wrap can never be reported out of order.
pub fn for_each_in<D: BlockDev + ?Sized>(d: &D, lo: u64, key: &[u8; 32], f: &mut dyn FnMut(u64, &[u8])) {
    let Ok(h) = head(d, lo, key) else { return };
    if h == 0 {
        return;
    }
    let first = h.saturating_sub(SLOTS - 1).max(1);
    for seq in first..=h {
        let slot = seq % SLOTS;
        let mut s = [0u8; 512];
        if d.read_block(lo + slot, &mut s).is_err() {
            continue;
        }
        if let Some((q, len)) = decode(key, slot, &s) {
            if q == seq {
                f(q, &s[HDR..HDR + len]);
            }
        }
    }
}

/// The record key for this boot (set once by `init` from the SRK); None = no history this boot.
static mut KEY: Option<[u8; 32]> = None;

/// Called once at ARI driver install with the device SRK (main.rs `seal_srk()`).
pub fn init(srk: &[u8; 32]) {
    unsafe { KEY = Some(key_from_srk(srk)) }
}

fn key() -> Option<[u8; 32]> {
    unsafe { KEY }
}

/// An eMMC handle whose only writable sectors are the `AriLog` region (its own Gate-2 window).
#[cfg(all(feature = "cm5", feature = "p15-write"))]
fn dev() -> Option<(arch_aarch64::emmc::Emmc, u64)> {
    let mut dev = arch_aarch64::emmc::Emmc::probe().ok()?;
    let mut mbr = [0u8; 512];
    dev.read_block(0, &mut mbr).ok()?;
    let dv = crate::datavol::DataVol::from_mbr(&mbr)?;
    let (lo, hi) = dv.region(crate::datavol::Region::AriLog);
    let (blo, bhi) = dv.bounds();
    dev.set_data_volume(blo, bhi);
    if dev.arm_write_window(lo, hi) != (lo, hi) {
        return None;
    }
    Some((dev, lo))
}

/// Persist one calibration record. False = no key, no DataVolume, or the write / read-back failed.
pub fn append(rec: &[u8]) -> bool {
    let Some(_k) = key() else { return false };
    #[cfg(all(feature = "cm5", feature = "p15-write"))]
    {
        let Some((mut d, lo)) = dev() else { return false };
        return append_to(&mut d, lo, &_k, rec);
    }
    #[allow(unreachable_code)]
    {
        let _ = rec;
        false
    }
}

/// Visit the stored calibration records, oldest first.
pub fn for_each(f: &mut dyn FnMut(u64, &[u8])) {
    let Some(_k) = key() else { return };
    #[cfg(all(feature = "cm5", feature = "p15-write"))]
    if let Some((d, lo)) = dev() {
        for_each_in(&d, lo, &_k, f);
    }
    let _ = f;
}

/// `[P-arilog]`: the ring on an in-memory disk.
pub fn selftest() -> bool {
    const N: usize = SLOTS as usize + 2; // the region plus one sector on each side (must never be touched)
    struct Mem {
        s: [[u8; 512]; N],
        fail: bool,
    }
    impl BlockDev for Mem {
        fn block_count(&self) -> u64 {
            N as u64
        }
        fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), hal::BlockErr> {
            *buf = *self.s.get(lba as usize).ok_or(hal::BlockErr::OutOfRange)?;
            Ok(())
        }
        fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), hal::BlockErr> {
            if self.fail {
                return Err(hal::BlockErr::Io);
            }
            *self.s.get_mut(lba as usize).ok_or(hal::BlockErr::OutOfRange)? = *buf;
            Ok(())
        }
    }
    let lo = 1u64;
    let key = key_from_srk(&[7u8; 32]);
    let other = key_from_srk(&[8u8; 32]);
    let m = &mut Mem { s: [[0xA5u8; 512]; N], fail: false };
    for i in 0..SLOTS {
        m.s[(lo + i) as usize] = [0u8; 512];
    }
    let collect = |m: &Mem, k: &[u8; 32]| {
        let mut v: [(u64, u8, usize); SLOTS as usize] = [(0, 0, 0); SLOTS as usize];
        let mut n = 0;
        for_each_in(m, lo, k, &mut |q, p| {
            if n < v.len() {
                v[n] = (q, p.first().copied().unwrap_or(0), p.len());
                n += 1;
            }
        });
        (v, n)
    };
    let fresh = head(m, lo, &key) == Ok(0) && collect(m, &key).1 == 0;
    let mut ok = true;
    for i in 1..=3u8 {
        ok &= append_to(m, lo, &key, &[i; 44]);
    }
    let (v, n) = collect(m, &key);
    let ordered = ok && n == 3 && v[0] == (1, 1, 44) && v[1] == (2, 2, 44) && v[2] == (3, 3, 44);
    // wrap: SLOTS + 2 more appends — exactly SLOTS records remain, oldest first, the newest last
    let mut wrap_ok = true;
    for i in 4..=(SLOTS as u8 + 5) {
        wrap_ok &= append_to(m, lo, &key, &[i; 440]);
    }
    let (v, n) = collect(m, &key);
    let h = SLOTS + 5;
    let wrapped = wrap_ok && n == SLOTS as usize && v[0].0 == h - SLOTS + 1 && v[n - 1] == (h, h as u8, 440) && v.windows(2).all(|w| w[1].0 == w[0].0 + 1);
    // a torn newest record: skipped, the head falls back, the next append reuses that seq (the torn one is gone)
    let hs = (lo + h % SLOTS) as usize;
    m.s[hs][100] ^= 0xFF;
    let torn = head(m, lo, &key) == Ok(h - 1) && collect(m, &key).1 == SLOTS as usize - 1 && append_to(m, lo, &key, b"x") && head(m, lo, &key) == Ok(h);
    // forged: a record under another key, and a genuine record copied into a foreign slot, are both ignored
    let fs = (lo + (h + 1) % SLOTS) as usize; // the oldest slot
    m.s[fs] = encode(&other, h + 1, b"forged").unwrap();
    let wrong_key = head(m, lo, &key) == Ok(h) && collect(m, &other).1 <= 1;
    m.s[fs] = m.s[hs];
    let moved = head(m, lo, &key) == Ok(h);
    let oversize = encode(&key, 1, &[0u8; PAYLOAD_MAX + 1]).is_none() && !append_to(m, lo, &key, &[0u8; PAYLOAD_MAX + 1]);
    m.fail = true;
    let refused = !append_to(m, lo, &key, b"y") && head(m, lo, &key) == Ok(h);
    let fenced = m.s[0] == [0xA5u8; 512] && m.s[N - 1] == [0xA5u8; 512];
    let pass = fresh && ordered && wrapped && torn && wrong_key && moved && oversize && refused && fenced;
    arch_aarch64::_print(format_args!(
        " [P-arilog] {} — #160 ARI calibration ring ({} slots, HMAC under HKDF(SRK)): fresh empty {} oldest-first {} wrap keeps the newest {} {} torn newest skipped {} foreign key ignored {} slot-moved copy ignored {} oversize refused {} refused write {} region fenced {}\n",
        if pass { "PASS" } else { "FAIL" }, SLOTS, fresh, ordered, SLOTS, wrapped, torn, wrong_key, moved, oversize, refused, fenced
    ));
    pass
}
