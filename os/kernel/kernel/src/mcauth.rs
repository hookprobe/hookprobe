// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Owner authentication for the on-device Mission Control (ADR 0037 D3 (retired 2026-11-12; see in part 0051 / 0054 / 0058 / 0059), ADR 0047 D2).
//!
//! **Physical possession is the only credential; no default password, ever.** The flasher mints
//! a random owner TOKEN at flash time and shows it to the operator once. The device stores only a
//! salted VERIFIER, `sha256(salt ‖ token)`, in `OWNER.TXT` on the boot partition (a fixed-size
//! placeholder the image factory reserves and the flasher patches in place). Reading the eMMC
//! never reveals the token.
//!
//! - `/api/login` with the right token mints a session (128-bit id from the caller's RNG) carried
//!   in an `HttpOnly; SameSite=Strict` cookie — same-origin `fetch` and `EventSource` send it.
//! - An UNCLAIMED device (no verifier) refuses every protected route: there is NO open
//!   "first visitor claims it" window (the race ADR 0037 (retired 2026-11-12; see in part 0051 / 0054 / 0058 / 0059) closes).
//! - Failed logins are throttled (a 128-bit token is not brute-forceable anyway; the throttle
//!   just keeps a flood from costing CPU).
//!
//! Pure + allocation-free; the caller supplies the clock and the random source. `[P-mcauth]`.

use boot_abi::sha256;

/// `OWNER.TXT` is exactly this many bytes (the factory reserves it; the flasher overwrites it in
/// place, so its length must never change).
pub const OWNER_FILE_LEN: usize = 128;
/// 8.3 name of the owner file on the boot partition.
pub const OWNER_8_3: &[u8; 11] = b"OWNER   TXT";

const MAX_SESSIONS: usize = 8;
const SESSION_TTL_MS: u64 = 12 * 3600 * 1000;
const FAIL_WINDOW_MS: u64 = 60_000;
const MAX_FAILS_PER_WINDOW: u32 = 5;
pub const COOKIE: &str = crate::httpreq::SESSION_COOKIE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub salt: [u8; 16],
    pub verifier: [u8; 32],
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

pub fn unhex<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = (hexval(s[2 * i])? << 4) | hexval(s[2 * i + 1])?;
    }
    Some(out)
}

/// Parse `OWNER.TXT`: `HQOWN1 <salt:32 hex> <verifier:64 hex>` (space-padded to the fixed
/// length). Anything else — including the factory's `HQOWN0 unclaimed` placeholder — is
/// UNCLAIMED (`None`), fail-closed.
pub fn parse_owner(file: &[u8]) -> Option<Owner> {
    let mut it = file.split(|&c| c == b' ' || c == b'\n' || c == b'\r').filter(|t| !t.is_empty());
    if it.next()? != b"HQOWN1" {
        return None;
    }
    let salt = unhex::<16>(it.next()?)?;
    let verifier = unhex::<32>(it.next()?)?;
    Some(Owner { salt, verifier })
}

/// Load the owner verifier from `OWNER.TXT` on the first (boot) partition of `dev` — the same
/// read path on QEMU virtio-blk and the CM5 eMMC. `None` = unclaimed (no file, or a placeholder).
pub fn load_owner<D: hal::BlockDev>(dev: &D) -> Option<Owner> {
    let mut sec = [0u8; 512];
    dev.read_block(0, &mut sec).ok()?;
    let p1 = crate::store::parse_mbr(&sec)[0].start; #[cfg(all(feature = "cloud", not(feature = "cm5")))] let p1 = crate::clouddisk::boot_start(dev, p1);
    if p1 == 0 {
        return None;
    }
    let (lba, _n) = crate::fat::locate_contiguous(dev, p1, OWNER_8_3)?;
    dev.read_block(lba, &mut sec).ok()?;
    set_owner_file_hash(boot_abi::sha256::digest(&sec[..OWNER_FILE_LEN]));
    parse_owner(&sec[..OWNER_FILE_LEN])
}

/// sha256 of the OWNER.TXT this boot read (G28: a journal owner-key rotation applies only while OWNER.TXT is
/// still the file it replaced — re-flashing a new OWNER.TXT is the physical-access recovery and must win).
static mut OWNER_FILE_HASH: [u8; 32] = [0; 32];
pub fn set_owner_file_hash(h: [u8; 32]) {
    unsafe { *core::ptr::addr_of_mut!(OWNER_FILE_HASH) = h };
}
pub fn owner_file_hash() -> [u8; 32] {
    unsafe { *core::ptr::addr_of!(OWNER_FILE_HASH) }
}

/// `sha256(salt ‖ token)`.
pub fn verifier_for(salt: &[u8; 16], token: &[u8]) -> [u8; 32] {
    let mut h = sha256::Hasher::new();
    h.update(salt);
    h.update(token);
    h.finish()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

#[derive(Debug, PartialEq, Eq)]
pub enum LoginErr {
    Unclaimed,
    BadToken,
    Throttled,
    /// The random source failed: no session can be minted (fail-closed; the sensor keeps running).
    NoEntropy,
}

/// The device's auth state (one instance, owned by the serve loop).
pub struct Auth {
    owner: Option<Owner>,
    sessions: [([u8; 16], u64); MAX_SESSIONS],
    fails: u32,
    fail_window_start: u64,
    /// Per-source login failures: (IPv4, failures in the window, window start). A source that keeps
    /// guessing throttles only itself; `GLOBAL_LOGIN_FAILS` bounds the wrong keys of all sources together.
    src: [(u32, u32, u64); SRC_SLOTS],
    login_fails: u32,
    login_window_start: u64,
}

/// One slot per address of a /24 LAN: a count is then never lost to a guesser who takes turns over many addresses
/// below the per-source limit (each LAN address needs its own lease). 16 bytes a slot, in the static `AUTH`.
const SRC_SLOTS: usize = 256;
/// Wrong keys of all sources together, per window — far above one household's typing, far below a useful guess
/// rate against a random owner key (the image builder makes 24 characters, 120 bits). Past it a wrong key answers `Throttled`; a correct key is
/// always accepted (assessment F-06: checked before the key, this limit let others lock the owner out).
const GLOBAL_LOGIN_FAILS: u32 = 60;

impl Auth {
    pub const fn new(owner: Option<Owner>) -> Self {
        Auth { owner, sessions: [([0; 16], 0); MAX_SESSIONS], fails: 0, fail_window_start: 0, src: [(0, 0, 0); SRC_SLOTS], login_fails: 0, login_window_start: 0 }
    }

    pub fn claimed(&self) -> bool {
        self.owner.is_some()
    }

    /// Exchange the owner token for a session id. `rand16` supplies 16 random bytes (`None` =
/// entropy failure → `NoEntropy`, never a predictable id).
    pub fn login(&mut self, token: &[u8], now_ms: u64, rand16: impl FnOnce() -> Option<[u8; 16]>) -> Result<[u8; 16], LoginErr> {
        self.login_from([0; 4], token, now_ms, rand16)
    }

    /// `login` for a client at `peer`: failures are counted per source (5 per minute each) and for all
    /// sources together (`GLOBAL_LOGIN_FAILS`), so a hostile LAN host throttles itself, not the owner. Order: the
    /// source's own limit, then the key, then the global limit for a wrong key only.
    pub fn login_from(&mut self, peer: [u8; 4], token: &[u8], now_ms: u64, rand16: impl FnOnce() -> Option<[u8; 16]>) -> Result<[u8; 16], LoginErr> {
        let owner = self.owner.ok_or(LoginErr::Unclaimed)?;
        if now_ms.saturating_sub(self.login_window_start) >= FAIL_WINDOW_MS {
            self.login_window_start = now_ms;
            self.login_fails = 0;
        }
        let ip = u32::from_be_bytes(peer);
        // this source's slot (a stale window counts as zero), else the slot with the oldest window among those not
        // throttled now, so a throttled source keeps its count when many sources appear; if every slot is
        // throttled, the oldest of all, so a new source can always present a correct key
        let held = |e: &(u32, u32, u64)| e.2 != 0 && e.1 >= MAX_FAILS_PER_WINDOW && now_ms.saturating_sub(e.2) < FAIL_WINDOW_MS;
        let i = (0..SRC_SLOTS).find(|&k| self.src[k].0 == ip && self.src[k].2 != 0)
            .or_else(|| (0..SRC_SLOTS).filter(|&k| !held(&self.src[k])).min_by_key(|&k| self.src[k].2))
            .unwrap_or_else(|| (0..SRC_SLOTS).min_by_key(|&k| self.src[k].2).unwrap_or(0));
        // (a window start of 0 = an empty slot: never matched, always re-initialised)
        if self.src[i].0 != ip || self.src[i].2 == 0 || now_ms.saturating_sub(self.src[i].2) >= FAIL_WINDOW_MS {
            self.src[i] = (ip, 0, now_ms.max(1));
        }
        if self.src[i].1 >= MAX_FAILS_PER_WINDOW {
            return Err(LoginErr::Throttled);
        }
        if !ct_eq(&verifier_for(&owner.salt, token), &owner.verifier) {
            // counted also past the global limit; the answer says nothing about the key either way
            self.src[i].1 += 1;
            self.login_fails = self.login_fails.saturating_add(1);
            return Err(if self.login_fails > GLOBAL_LOGIN_FAILS { LoginErr::Throttled } else { LoginErr::BadToken });
        }
        let id = rand16().ok_or(LoginErr::NoEntropy)?;
        // Reuse an expired slot, else evict the session closest to expiry.
        let slot = (0..MAX_SESSIONS)
            .find(|&i| self.sessions[i].1 <= now_ms)
            .unwrap_or_else(|| (0..MAX_SESSIONS).min_by_key(|&i| self.sessions[i].1).unwrap_or(0));
        self.sessions[slot] = (id, now_ms + SESSION_TTL_MS);
        Ok(id)
    }

    /// ADR 0053: re-check the owner key for a high-impact action (no new session; shares the login
    /// throttle so it cannot be used to guess the key faster).
    pub fn reauth(&mut self, token: &[u8], now_ms: u64) -> bool {
        let Some(owner) = self.owner else { return false };
        if now_ms.saturating_sub(self.fail_window_start) >= FAIL_WINDOW_MS {
            self.fail_window_start = now_ms;
            self.fails = 0;
        }
        if self.fails >= MAX_FAILS_PER_WINDOW {
            return false;
        }
        let ok = ct_eq(&verifier_for(&owner.salt, token), &owner.verifier);
        if !ok {
            self.fails += 1;
        }
        ok
    }

    /// Parity G28: end this session (logout), or every session ("log out everywhere"). Returns
    /// whether a live session was ended.
    pub fn logout(&mut self, cookie_hex: Option<&str>, all: bool, now_ms: u64) -> bool {
        let Some(id) = cookie_hex.and_then(|c| unhex::<16>(c.as_bytes())) else { return false };
        let mine = self.sessions.iter().position(|(s, exp)| *exp > now_ms && ct_eq(s, &id));
        if mine.is_none() {
            return false;
        }
        for s in self.sessions.iter_mut() {
            if all || ct_eq(&s.0, &id) {
                *s = ([0; 16], 0);
            }
        }
        true
    }

    /// Live sessions (for the UI's "signed in on N devices").
    pub fn live_sessions(&self, now_ms: u64) -> usize {
        self.sessions.iter().filter(|(_, exp)| *exp > now_ms).count()
    }

    /// Is `cookie_hex` (the `hq_session` cookie value) a live session?
    pub fn check(&self, cookie_hex: Option<&str>, now_ms: u64) -> bool {
        let Some(id) = cookie_hex.and_then(|c| unhex::<16>(c.as_bytes())) else { return false };
        self.sessions.iter().any(|(s, exp)| *exp > now_ms && ct_eq(s, &id))
    }
}

/// Hex-encode a session id for the cookie.
pub fn session_hex(id: &[u8; 16], out: &mut [u8; 32]) {
    const H: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in id.iter().enumerate() {
        out[2 * i] = H[(b >> 4) as usize];
        out[2 * i + 1] = H[(b & 0xf) as usize];
    }
}

/// `[P-mcauth]` — claim/login/session/throttle semantics. Pure; QEMU-provable.
#[cfg(not(feature = "cm5"))]
pub fn mcauth_selftest() -> bool {
    macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }
    let salt = [7u8; 16];
    let token = b"hq-test-owner-token-0123456789";
    let v = verifier_for(&salt, token);
    let mut file = [b' '; OWNER_FILE_LEN];
    let line_head = b"HQOWN1 07070707070707070707070707070707 ";
    file[..line_head.len()].copy_from_slice(line_head);
    let mut vh = [0u8; 64];
    {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        lo.copy_from_slice(&v[..16]);
        hi.copy_from_slice(&v[16..]);
        session_hex(&lo, &mut a);
        session_hex(&hi, &mut b);
        vh[..32].copy_from_slice(&a);
        vh[32..].copy_from_slice(&b);
    }
    file[line_head.len()..line_head.len() + 64].copy_from_slice(&vh);
    let owner = parse_owner(&file);
    let placeholder_unclaimed = parse_owner(b"HQOWN0 unclaimed").is_none();
    let mut auth = Auth::new(owner);
    let unclaimed_refused = Auth::new(None).login(token, 0, || Some([1; 16])) == Err(LoginErr::Unclaimed);
    let bad = auth.login(b"wrong", 1000, || Some([2; 16])) == Err(LoginErr::BadToken);
    let id = auth.login(token, 2000, || Some([0xAB; 16]));
    let mut hex = [0u8; 32];
    let good = match id {
        Ok(i) => {
            session_hex(&i, &mut hex);
            true
        }
        Err(_) => false,
    };
    let cookie = core::str::from_utf8(&hex).unwrap_or("");
    let session_ok = auth.check(Some(cookie), 3000) && !auth.check(Some("00000000000000000000000000000000"), 3000)
        && !auth.check(None, 3000) && !auth.check(Some(cookie), 2000 + SESSION_TTL_MS + 1);
    for _ in 0..MAX_FAILS_PER_WINDOW {
        let _ = auth.login(b"x", 4000, || Some([3; 16]));
    }
    // a source that guessed 5 times is throttled; another source (the owner on another device) still signs in
    let other_src = auth.login_from([10, 99, 0, 23], token, 4002, || Some([6; 16])).is_ok();
    let throttled = auth.login(token, 4001, || Some([4; 16])) == Err(LoginErr::Throttled)
        && auth.login(token, 4000 + FAIL_WINDOW_MS + 1, || Some([5; 16])).is_ok();
    // G28 logout: ends this session only; `all` ends every session; a forged cookie ends nothing.
    let logout_ok = {
        let mut a = Auth::new(owner);
        let s1 = a.login(token, 10_000, || Some([7; 16]));
        let s2 = a.login(token, 10_001, || Some([8; 16]));
        match (s1, s2) {
            (Ok(i1), Ok(i2)) => {
                let (mut h1, mut h2) = ([0u8; 32], [0u8; 32]);
                session_hex(&i1, &mut h1);
                session_hex(&i2, &mut h2);
                let (c1, c2) = (core::str::from_utf8(&h1).unwrap_or(""), core::str::from_utf8(&h2).unwrap_or(""));
                let forged = !a.logout(Some("00000000000000000000000000000000"), true, 10_002) && a.live_sessions(10_002) == 2;
                let one = a.logout(Some(c1), false, 10_003) && !a.check(Some(c1), 10_004) && a.check(Some(c2), 10_004);
                let again = !a.logout(Some(c1), false, 10_005);
                let s3 = a.login(token, 10_006, || Some([9; 16])).is_ok();
                let all = a.logout(Some(c2), true, 10_007) && a.live_sessions(10_008) == 0;
                forged && one && again && s3 && all
            }
            _ => false,
        }
    };
    // F-06: 60 wrong keys from 12 sources fill the global limit; the owner's correct key is still accepted, a wrong
    // key is then `Throttled` and still counted (the 5th wrong key throttles that source for a correct key too)
    let f06 = {
        let mut a = Auth::new(owner);
        let mut all_bad = true;
        for s in 1..=12u8 {
            for _ in 0..MAX_FAILS_PER_WINDOW {
                all_bad &= a.login_from([10, 99, 0, s], b"x", 20_000 + s as u64, || None) == Err(LoginErr::BadToken);
            }
        }
        let owner_in = a.login_from([10, 99, 0, 13], token, 20_100, || Some([11; 16])).is_ok();
        let mut over = true;
        for _ in 0..MAX_FAILS_PER_WINDOW {
            over &= a.login_from([10, 99, 0, 14], b"x", 20_101, || None) == Err(LoginErr::Throttled);
        }
        let counted = a.login_fails == 65 && a.login_from([10, 99, 0, 14], token, 20_102, || Some([12; 16])) == Err(LoginErr::Throttled);
        // every slot in use: sources 1..N-1 throttled (source 1 has the oldest window), source N with one failure.
        // A new source takes the oldest slot that is NOT throttled (source N's), and source 1 keeps its count
        let ipn = |k: usize| (0x0a63_0000u32 + k as u32).to_be_bytes();
        let mut c = Auth::new(owner);
        for k in 1..SRC_SLOTS {
            for _ in 0..MAX_FAILS_PER_WINDOW {
                let _ = c.login_from(ipn(k), b"x", 40_000 + k as u64, || None);
            }
        }
        let _ = c.login_from(ipn(SRC_SLOTS), b"x", 41_000, || None);
        let new_in = c.login_from(ipn(SRC_SLOTS + 1), token, 41_001, || Some([13; 16])).is_ok();
        let kept = c.login_from(ipn(1), token, 41_002, || Some([14; 16])) == Err(LoginErr::Throttled)
            && c.src.iter().all(|e| e.0 != u32::from_be_bytes(ipn(SRC_SLOTS)))
            && c.src.iter().filter(|e| e.1 >= MAX_FAILS_PER_WINDOW).count() == SRC_SLOTS - 1;
        // every slot throttled: a new source with the correct key still gets in
        let _ = c.login_from(ipn(SRC_SLOTS + 1), b"x", 41_003, || None);
        for _ in 0..MAX_FAILS_PER_WINDOW {
            let _ = c.login_from(ipn(SRC_SLOTS + 1), b"x", 41_004, || None);
        }
        let full_in = c.src.iter().all(|e| e.1 >= MAX_FAILS_PER_WINDOW) && c.login_from(ipn(SRC_SLOTS + 2), token, 41_005, || Some([15; 16])).is_ok();
        all_bad && owner_in && over && counted && new_in && kept && full_in
    };
    let pass = owner.is_some() && placeholder_unclaimed && unclaimed_refused && bad && good && session_ok && throttled && other_src && logout_ok && f06;
    kprint!(" [P-mcauth] {} — owner auth (ADR 0037 D3): verifier parsed={} placeholder=unclaimed={} unclaimed refuses login={} bad token refused={} token→session={} session cookie valid/forged/absent/expired={} throttle+recovery={} another source unaffected by a guessing host={} logout (this session / everywhere / forged ends nothing)={} F-06 (a correct key is accepted past the global limit, a wrong one is throttled and counted, with every slot in use a new source takes a slot that is not throttled and a throttled source keeps its count, a new source gets in with every slot throttled)={}\n",
        if pass { "PASS" } else { "FAIL" }, owner.is_some(), placeholder_unclaimed, unclaimed_refused, bad, good, session_ok, throttled, other_src, logout_ok, f06);
    pass
}

/// ADR 0053: a short tag naming a session in the records (actions, access): four bytes of a digest of its id, so no part
/// of the cookie is in a record that is kept or shown. Zeros: no session.
pub fn session_tag(cookie_hex: Option<&str>) -> [u8; 4] {
    let Some(id) = cookie_hex.and_then(|c| unhex::<16>(c.as_bytes())) else { return [0; 4] };
    let mut m = [0u8; 22];
    m[..6].copy_from_slice(b"HQTAG1");
    m[6..].copy_from_slice(&id);
    let d = boot_abi::sha256::digest(&m);
    [d[0], d[1], d[2], d[3]]
}

/// ADR 0053: the CSRF token for a session — derived from the session id, so it needs no extra state.
/// Pages read it with a same-origin GET; a cross-site page cannot (no CORS), so it cannot forge writes.
pub fn csrf_token(cookie_hex: Option<&str>, out: &mut [u8; 32]) -> bool {
    let Some(id) = cookie_hex.and_then(|c| unhex::<16>(c.as_bytes())) else { return false };
    let mut m = [0u8; 23];
    m[..7].copy_from_slice(b"HQCSRF1");
    m[7..].copy_from_slice(&id);
    let d = boot_abi::sha256::digest(&m);
    let mut t = [0u8; 16];
    t.copy_from_slice(&d[..16]);
    session_hex(&t, out);
    true
}

/// Constant-time comparison of a presented CSRF token with the session's.
pub fn csrf_ok(cookie_hex: Option<&str>, presented: &str) -> bool {
    let mut want = [0u8; 32];
    if !csrf_token(cookie_hex, &mut want) || presented.len() != 32 {
        return false;
    }
    let mut d = 0u8;
    for (a, b) in want.iter().zip(presented.as_bytes()) {
        d |= a ^ b;
    }
    d == 0
}
