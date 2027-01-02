// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0055 stage B — the owner-rules API over the journal (`ownerjournal.rs`).
//!
//! `POST /api/owner-rules` (form body): `op=set|remove`, `kind=device_policy|shield_allow|shield_block|
//! shield_profile`, `target` (MAC or domain), `value` (policy / profile name; set only), `reason` (≥ 3 chars),
//! `permanent=true` (REQUIRED for a set — the explicit confirmation), `owner_key` (re-authentication, ALWAYS:
//! every journal write is a durable change), `seq`, optional `dry_run=1` (preview only, nothing written).
//! Guards are ADR 0053's: same Origin, CSRF, strictly increasing per-session seq. Accepted changes are journal
//! records (their own audit); REFUSALS go to a RAM ring here — never to the eMMC, so an attacker cannot fill
//! the journal with refused attempts.
//! `GET /api/owner-rules`: every active rule with its effective result (`effective` / `shadowed_by`), the
//! journal status, and the recent refusals.
use crate::actionapi::{form_get, origin_ok, Ctx};
use crate::devpolicy::{Pol, ShieldProfile};
use crate::ownerjournal::{self as oj, Kind, OP_CLEAR, OP_REMOVE, OP_SET};
use hal::{BlockDev, BlockErr};

/// A RAM block store for QEMU / images without persistence (the API and its guards stay testable).
struct RamStore {
    s: [[u8; 512]; 64],
}
impl BlockDev for RamStore {
    fn block_count(&self) -> u64 {
        64
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        *buf = *self.s.get(lba as usize).ok_or(BlockErr::OutOfRange)?;
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        *self.s.get_mut(lba as usize).ok_or(BlockErr::OutOfRange)? = *buf;
        Ok(())
    }
}

static mut RAM: RamStore = RamStore { s: [[0u8; 512]; 64] };
static mut DEV: Option<&'static mut dyn BlockDev> = None;
static mut J: Option<oj::Journal> = None;

/// ADR 0056 D6: a durable audit record for an artifact activation (or its rollback). Returns the journal
/// seq, or None when the journal is RAM-only / full / failed (the activation itself is not undone).
pub fn audit_artifact(ty: &str, value: u8, reason: &[u8], session: [u8; 4], ms: u64) -> Option<u64> {
    let mut r = oj::rec(Kind::Artifact, OP_SET, ty.as_bytes(), value, reason);
    r.session = u32::from_le_bytes(session);
    r.ms = ms;
    unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => j.append(&mut **d, r).ok(),
            _ => None,
        }
    }
}
/// The note about the trust record, if one is due (`anchor::start`): before anything else is written to the journal. Without
/// it the record still decides; a later start writes the note.
#[cfg_attr(not(all(feature = "cm5", feature = "p15-write")), allow(dead_code))]
pub fn write_anchor_note() {
    if let Some(n) = crate::anchor::start::take_note() {
        let done = unsafe { PERSISTENT } && unsafe {
            match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
                (Some(j), Some(d)) => j.append(&mut **d, oj::anchor_note_rec(n)).is_ok(),
                _ => false,
            }
        };
        arch_aarch64::_print(format_args!(" [ANCHOR] note in the owner journal (trust record number {} or higher): {}\n", n, if done { "written" } else { "NOT written, the next start tries again" }));
    }
}
static mut PERSISTENT: bool = false;
/// Bytes the persistent journal has written (0 for the RAM journal) — `GET /api/system` storage.
#[cfg_attr(not(feature = "appersist"), allow(dead_code))]
pub fn journal_used() -> u64 {
    unsafe {
        match (*core::ptr::addr_of!(J)).as_ref() {
            Some(j) if PERSISTENT => j.used_bytes(),
            _ => 0,
        }
    }
}
/// The journal on the card was read strictly, every head and every record to the end (asked in a locked start only).
static mut WHOLE: bool = false;
static mut LAST_REPLAY: oj::Replay = oj::Replay { records: 0, unknown: 0, damaged: false, full: false, rollback: false, anchor: 0 };

/// Install the persistent store (AP image boot): `dev` armed for `[lo, hi)`, keyed by the device SRK.
#[cfg_attr(not(feature = "appersist"), allow(dead_code))]
pub fn install(dev: &'static mut dyn BlockDev, lo: u64, hi: u64, srk: &[u8; 32]) -> oj::Replay {
    crate::mcauth::set_device_secret(srk);
    let mut j = oj::Journal::new(lo, hi, srk);
    j.shut = crate::anchor::start::locked().is_some();
    if j.shut {
        // a locked start needs a journal that reads to its end. Three tries, and no new one after ten seconds
        use crate::anchor::v4::Journal as Says;
        let t = crate::superv::now_ms();
        unsafe { WHOLE = (0..3).any(|i| (i == 0 || crate::superv::now_ms() < t + 10_000) && matches!(oj::Journal::look(&*dev, lo, hi, Some(srk)), Says::Noted(_) | Says::NoNote)) };
    }
    let r = j.replay(&*dev); #[cfg(feature = "kr3")] crate::condsign::boot_check(); // kr3: pairings the anchor no longer verifies are dropped, loudly
    unsafe {
        DEV = Some(dev);
        J = Some(j);
        PERSISTENT = true;
        LAST_REPLAY = r;
    }
    r
}

/// No persistent store: a RAM journal (rules last until reboot; the API says `persistent: false`).
pub fn install_ram(srk: &[u8; 32]) {
    unsafe {
        let ram: &'static mut RamStore = &mut *core::ptr::addr_of_mut!(RAM);
        ram.s = [[0u8; 512]; 64];
        let mut j = oj::Journal::new(0, 64, srk);
        j.shut = crate::anchor::start::locked().is_some();
        J = Some(j);
        DEV = Some(ram);
        PERSISTENT = false;
        LAST_REPLAY = oj::Replay::default();
    }
}

/// Self-tests: is a journal installed? And take away the one a request installed when there was none: its records
/// would count in the journals of later tests.
pub fn installed() -> bool {
    unsafe { (*core::ptr::addr_of!(J)).is_some() }
}
pub fn uninstall() {
    unsafe {
        J = None;
        DEV = None;
    }
}

// ---- refusal ring (RAM) ----
#[derive(Clone, Copy)]
struct Refusal {
    ms: u64,
    session: [u8; 4],
    why: &'static str,
}
const RF0: Refusal = Refusal { ms: 0, session: [0; 4], why: "" };
static mut REFUSED: [Refusal; 16] = [RF0; 16];
static mut RHEAD: usize = 0;

fn refuse(c: &Ctx, why: &'static str) -> Result<Outcome, &'static str> {
    unsafe {
        REFUSED[RHEAD % 16] = Refusal { ms: c.now_ms, session: crate::mcauth::session_tag(c.session), why };
        RHEAD += 1;
    }
    Err(why)
}

/// What a write did (or, for a dry run, would do).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub seq: u64, // 0 for a dry run
    pub before: &'static str,
    pub after: &'static str,
    pub shadowed_by: &'static str, // "" when the rule takes effect
}

fn mac(s: &str) -> Option<[u8; 6]> {
    let mut m = [0u8; 6];
    let mut it = s.split([':', '-']);
    for b in m.iter_mut() {
        *b = u8::from_str_radix(it.next()?, 16).ok()?;
    }
    if it.next().is_some() || m[0] & 1 != 0 || m == [0; 6] {
        return None; // multicast / broadcast / zero refused (the DEVICES.TXT rules)
    }
    Some(m)
}

fn domain(s: &str) -> Option<&str> {
    let d = s.trim().trim_end_matches('.');
    let ok = d.len() >= 3 && d.len() <= oj::TARGET_MAX && d.contains('.') && !d.starts_with('.') && !d.contains("..")
        && d.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_')
        && !d.bytes().all(|c| c.is_ascii_digit() || c == b'.');
    ok.then_some(d)
}

fn pol_name(p: Pol) -> &'static str {
    p.name()
}

/// Does this owner-rule form remove the device `m` from the Wi-Fi?
pub fn removes(body: &[u8], m: &[u8; 6]) -> bool {
    let (mut a, mut b, mut t) = ([0u8; 192], [0u8; 192], [0u8; 192]);
    form_get(body, "kind", &mut a) == Some("wifi_removed") && form_get(body, "op", &mut b) == Some("set") && form_get(body, "target", &mut t).and_then(mac) == Some(*m)
}

/// Run every guard, then preview or append. Ok(outcome) or Err(why refused).
pub fn submit(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<Outcome, &'static str> {
    let mut b = [[0u8; 192]; 9];
    let [ref mut b0, ref mut b1, ref mut b2, ref mut b3, ref mut b4, ref mut b5, ref mut b7, ref mut b8, ref mut b9] = b;
    let op = form_get(body, "op", b0).unwrap_or("");
    let kind_s = form_get(body, "kind", b1).unwrap_or("");
    let target_s = form_get(body, "target", b2).unwrap_or("");
    let value_s = form_get(body, "value", b3).unwrap_or("");
    let reason = form_get(body, "reason", b4).unwrap_or("");
    let permanent = form_get(body, "permanent", b5) == Some("true");
    let seq: u64 = form_get(body, "seq", b7).and_then(|v| v.parse().ok()).unwrap_or(0);
    let dry = form_get(body, "dry_run", b8) == Some("1");
    // A-01 owner exceptions: a temporary grant's duration in seconds (absent = `permanent=true` decides)
    let expires: Option<u32> = form_get(body, "expires", b9).and_then(|v| v.parse().ok());
    let tag = crate::mcauth::session_tag(c.session);
    if unsafe { (*core::ptr::addr_of!(J)).is_none() } {
        install_ram(&[0u8; 32]); // an image without persistence: rules last until reboot (`persistent: false`)
    }
    if !origin_ok(c.origin, c.host) {
        return refuse(c, "origin");
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return refuse(c, "csrf");
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return refuse(c, "rate limited: at most 20 writes a minute per session");
    }
    if !crate::actions::accept_seq(tag, seq) {
        return refuse(c, "replay");
    }
    // ADR 0055 D7/D8: revoke every owner rule at once (the signed baseline + management floor are untouched).
    if op == "revoke_all" {
        if reason.trim().len() < 3 {
            return refuse(c, "reason required");
        }
        let mut n = 0usize;
        oj::for_each(&mut |_r: &oj::Rule| n += 1);
        let preview = Outcome { seq: 0, before: "owner rules active", after: "no owner rules (signed baseline only)", shadowed_by: "" };
        if dry {
            return Ok(preview);
        }
        if !permanent {
            return refuse(c, "permanent=true required");
        }
        if !auth.reauth_form(c.session, body, c.now_ms) {
            return refuse(c, "re-authentication failed");
        }
        let _ = n;
        let mut r = oj::rec(Kind::DevicePolicy, OP_CLEAR, b"*", 0, reason.as_bytes()); #[cfg(feature = "kr3")] if !crate::condsign::revoke_all() { return refuse(c, "conductor revocation epoch not durable"); }
        r.session = u32::from_le_bytes(tag);
        r.ms = c.now_ms;
        let res = unsafe {
            match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
                (Some(j), Some(d)) => j.append(&mut **d, r),
                _ => return refuse(c, "no journal"),
            }
        };
        return match res {
            Ok(seq) => {
                crate::devpolicy::reset_new(); // D-01: the `new_devices` setting went with the approvals (one record)
                Ok(Outcome { seq, ..preview })
            }
            Err(oj::JErr::Full) => refuse(c, "journal full"),
            Err(oj::JErr::RolledBack) => refuse(c, "rolled back: this journal is older than its anchored state — a factory reset is required before new owner changes"),
            Err(_) => refuse(c, "storage error"),
        };
    }
    let opc = match op {
        "set" => OP_SET,
        "remove" => OP_REMOVE,
        _ => return refuse(c, "op"),
    };
    // "Remove from the Wi-Fi" (`wifikeys`): refused when it joins, and in quarantine for an older image
    let removed = kind_s == "wifi_removed";
    let kind = match kind_s {
        "device_policy" | "wifi_removed" => Kind::DevicePolicy,
        "shield_allow" => Kind::ShieldAllow,
        "shield_block" => Kind::ShieldBlock,
        "shield_profile" => Kind::ShieldProfile,
        "device_label" => Kind::DeviceLabel,
        "lan_access" => Kind::LanAccess,
        _ => return refuse(c, "kind"),
    };
    if reason.trim().len() < 3 {
        return refuse(c, "reason required");
    }
    if kind == Kind::LanAccess {
        return lan_access(c, opc, target_s, value_s, reason, permanent, expires, body, dry, tag, auth);
    }
    // target + value (and the before/after preview)
    let mut tbuf = [0u8; oj::TARGET_MAX];
    let (tlen, value, before, after, shadow): (usize, u8, &'static str, &'static str, &'static str) = match kind {
        Kind::Artifact | Kind::OwnerKey | Kind::OwnerKey2 | Kind::AnchorNote | Kind::AlertHook | Kind::FactoryReset | Kind::LanAccess | Kind::NewDevices => return refuse(c, "kind"), #[cfg(feature = "kr3")] Kind::Conductor => return refuse(c, "kind"), #[cfg(feature = "htprt")] Kind::HtpDevice => return refuse(c, "kind"), #[cfg(feature = "htprt")] Kind::NodeKeys => return refuse(c, "kind"), #[cfg(feature = "graphsrv")] Kind::GraphLabel => return refuse(c, "kind"), // pairing goes through the node, never the rules API
        Kind::DeviceLabel => {
            // G47: target = the device's MAC, value = the new label (owner_label grammar); remove = back to DEVICES.TXT
            let Some(m) = mac(target_s) else { return refuse(c, "target") };
            tbuf[..6].copy_from_slice(&m);
            let mut cur = [0u8; oj::LABEL_MAX];
            let had = oj::owner_label(&m, &mut cur) > 0 || crate::devpolicy::signed_label(&m);
            let before = if had { "labelled" } else { "unlabelled" };
            if opc == OP_REMOVE {
                (6, 0, before, if crate::devpolicy::signed_label(&m) { "signed DEVICES.TXT label" } else { "unlabelled" }, "")
            } else {
                let v = value_s.trim().as_bytes();
                if !oj::label_ok(v) {
                    return refuse(c, "value: 1-31 characters: letters, digits, space . _ - ' ( ) ,");
                }
                tbuf[6..6 + v.len()].copy_from_slice(v);
                (6 + v.len(), 0, before, "labelled", "")
            }
        }
        Kind::DevicePolicy | Kind::ShieldProfile => {
            let Some(m) = mac(target_s) else { return refuse(c, "target") };
            tbuf[..6].copy_from_slice(&m);
            if removed {
                if opc == OP_SET && value_s != "true" {
                    return refuse(c, "value");
                }
                tbuf[6] = crate::wifikeys::MARK;
                let name = |r: bool| if r { "removed from the Wi-Fi" } else { "allowed on the Wi-Fi" };
                (7, Pol::Quarantine as u8, name(oj::wifi_removed(&m)), name(opc == OP_SET), "")
            } else if kind == Kind::DevicePolicy {
                let v = match (opc, value_s) {
                    (OP_REMOVE, _) => Pol::Full,
                    (_, "full") => Pol::Full,
                    (_, "internet_only") => Pol::InternetOnly,
                    (_, "lan_only") => Pol::LanOnly,
                    (_, "quarantine") => Pol::Quarantine,
                    _ => return refuse(c, "value"),
                };
                // D-01: a device with no signed line goes back to the owner's `new_devices` default, not always to full
                let line = crate::devpolicy::signed_policy(&m);
                let (signed, pinned) = line.unwrap_or((Pol::Full, false));
                let now = crate::devpolicy::policy_of(&m);
                let would = if opc == OP_REMOVE { line.map_or(crate::devpolicy::new_device_policy(), |l| l.0) } else if v.strictness_pub() > signed.strictness_pub() || !pinned { v } else { signed };
                let sh = if opc == OP_SET && would != v { "signed DEVICES.TXT line (pinned)" } else { "" };
                (6, v as u8, pol_name(now), pol_name(would), sh)
            } else {
                let v = match (opc, ShieldProfile::from_name(value_s.as_bytes())) {
                    (OP_REMOVE, _) => ShieldProfile::Standard,
                    (_, Some(v)) => v,
                    _ => return refuse(c, "value"),
                };
                let now = crate::devpolicy::shield_profile(&m);
                let pinned = crate::devpolicy::signed_policy(&m).is_some_and(|l| l.1);
                let (would, sh) = if pinned && opc == OP_SET { (now, "signed DEVICES.TXT line (pinned)") } else { (v, "") };
                (6, v as u8, now.name(), would.name(), sh)
            }
        }
        Kind::ShieldAllow | Kind::ShieldBlock => {
            let Some(d) = domain(target_s) else { return refuse(c, "target") };
            let lower = d.as_bytes();
            for (i, ch) in lower.iter().enumerate() {
                tbuf[i] = ch.to_ascii_lowercase();
            }
            let n = lower.len();
            let v = crate::shield::decide(&tbuf[..n]);
            let now = v.name();
            let sh = if opc == OP_SET { shield_shadow(kind, v, &tbuf[..n]) } else { "" };
            let after = match (kind, opc) {
                (_, OP_SET) if !sh.is_empty() => now,
                (Kind::ShieldAllow, OP_SET) => "allow-rule",
                (_, OP_SET) => "blocked",
                _ => "baseline",
            };
            (n, 1, now, after, sh)
        }
    };
    let preview = Outcome { seq: 0, before, after, shadowed_by: shadow };
    if dry {
        return Ok(preview);
    }
    if opc == OP_SET && !permanent {
        return refuse(c, "permanent=true required (or use a temporary action)");
    }
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return refuse(c, "re-authentication failed");
    }
    let mut r = oj::rec(kind, opc, &tbuf[..tlen], value, reason.as_bytes());
    r.session = u32::from_le_bytes(tag);
    r.ms = c.now_ms;
    let res = unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) if removed => {
                // two records, the quarantine rule outside: a power cut between them leaves the device restricted
                let q = oj::Record { tlen: 6, ..r };
                let (one, two) = if opc == OP_SET { (q, r) } else { (r, q) };
                j.append(&mut **d, one).and_then(|_| j.append(&mut **d, two))
            }
            (Some(j), Some(d)) => j.append(&mut **d, r),
            _ => return refuse(c, "no journal"),
        }
    };
    if removed && opc == OP_SET && res.is_ok() {
        if let Some(m) = mac(target_s) {
            crate::wifikeys::state().removed(m);
        }
    }
    match res {
        Ok(seq) => Ok(Outcome { seq, ..preview }),
        Err(oj::JErr::Full) => refuse(c, "journal full"),
        Err(oj::JErr::TooManyRules) => refuse(c, "too many rules"),
        Err(oj::JErr::RolledBack) => refuse(c, "rolled back: this journal is older than its anchored state — a factory reset is required before new owner changes"),
        Err(_) => refuse(c, "storage error"),
    }
}

/// A-01 (operator 2026-11-17, design #1253): an owner exception to the upstream-private block. `target` = a device
/// MAC or `any`; `value` = `<address>[/<len>][:<port>[-<port>]]`; `expires` = seconds (600 ..= 7 days) for a
/// temporary grant (RAM only, audit-journaled: a reboot ends it), or `permanent=true` for always (journaled,
/// replayed at boot). Guardrails: only upstream private destinations, not too broad, never the management network
/// or the device's own addresses; a device whose policy refuses the LAN stays refused (shown as shadowed).
#[allow(clippy::too_many_arguments)]
fn lan_access(c: &Ctx, opc: u8, target_s: &str, value_s: &str, reason: &str, permanent: bool, expires: Option<u32>, body: &[u8], dry: bool,
    tag: [u8; 4], auth: &mut crate::mcauth::Auth) -> Result<Outcome, &'static str> {
    let device = match target_s {
        "any" => None,
        t => Some(match mac(t) {
            Some(m) => m,
            None => return refuse(c, "target: a device MAC or 'any'"),
        }),
    };
    let (pfx_s, ports) = match value_s.rsplit_once(':') {
        Some((p, r)) if !p.contains(':') || p.contains('/') => {
            let (lo, hi) = r.split_once('-').unwrap_or((r, r));
            match (lo.parse::<u16>(), hi.parse::<u16>()) {
                (Ok(lo), Ok(hi)) if lo > 0 && lo <= hi => (p, (lo, hi)),
                _ => return refuse(c, "value: ports are <port> or <port>-<port>"),
            }
        }
        _ => (value_s, (0, 0)),
    };
    let dst = if pfx_s.contains('/') {
        match hal::policy::parse_prefix(pfx_s.as_bytes()) {
            Some(p) => p,
            None => return refuse(c, "value: <address>[/<len>][:<port>[-<port>]]"),
        }
    } else {
        match hal::policy::parse_addr(pfx_s.as_bytes()) {
            Some(a) => hal::policy::Prefix { addr: a, len: if a.v6 { 128 } else { 32 } },
            None => return refuse(c, "value: <address>[/<len>][:<port>[-<port>]]"),
        }
    };
    if let Some(why) = crate::lanaccess::exception_refusal(&dst, device.is_none()) {
        return refuse(c, why);
    }
    if reason.trim().len() < 3 {
        return refuse(c, "reason required");
    }
    let x = hal::lanaccess::Exception { device, dst, ports, expires_ms: 0 };
    let dur = match (opc, expires, permanent) {
        (OP_REMOVE, _, _) => 0,
        (_, Some(s), _) if (600..=604_800).contains(&s) => s,
        (_, Some(_), _) => return refuse(c, "expires: 600 to 604800 seconds"),
        (_, None, true) => 0,
        (_, None, false) => return refuse(c, "expires=<seconds> (temporary) or permanent=true (always) required"),
    };
    let shadow = match device {
        Some(m) if !crate::devpolicy::check(&m, crate::devpolicy::Dest::Lan) => "device policy (internet_only / quarantine)",
        _ => "",
    };
    let after = match (opc, dur) {
        (OP_REMOVE, _) => "blocked",
        (_, 0) => "allowed (always)",
        _ => "allowed (temporary)",
    };
    let preview = Outcome { seq: 0, before: if opc == OP_REMOVE { "allowed" } else { "blocked" }, after, shadowed_by: shadow };
    if dry {
        return Ok(preview);
    }
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return refuse(c, "re-authentication failed");
    }
    // R4: refuse BEFORE anything is journaled when the exception could not be held (it used to report success)
    if opc == OP_SET && !crate::lanaccess::can_add(&x) {
        return refuse(c, "too many exceptions");
    }
    let mut t = [0u8; hal::lanaccess::SCOPE_LEN];
    hal::lanaccess::encode(&x, dur, &mut t);
    // value 1 = always (applied + replayed), 2 = temporary (audit only — held in RAM below)
    let mut r = oj::rec(Kind::LanAccess, opc, &t, if opc == OP_SET && dur > 0 { 2 } else { 1 }, reason.as_bytes());
    r.session = u32::from_le_bytes(tag);
    r.ms = c.now_ms;
    let res = unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => j.append(&mut **d, r),
            _ => return refuse(c, "no journal"),
        }
    };
    match res {
        Ok(seq) => {
            if opc == OP_SET {
                if dur > 0 {
                    if !crate::lanaccess::grant_temporary(x, dur) {
                        return refuse(c, "too many exceptions");
                    }
                } else {
                    crate::lanaccess::resolve_blocks(&x);
                }
            } else {
                let _ = crate::lanaccess::table().remove(x.device, x.dst, x.ports); // a temporary one too
            }
            Ok(Outcome { seq, ..preview })
        }
        Err(oj::JErr::Full) => refuse(c, "journal full"),
        Err(oj::JErr::RolledBack) => refuse(c, "rolled back: this journal is older than its anchored state — a factory reset is required before new owner changes"),
        Err(_) => refuse(c, "storage error"),
    }
}

fn kind_name(k: u8) -> &'static str {
    Kind::from_u8(k).map_or("?", |k| k.name())
}

// ---- D-01: the owner setting for new devices -----------------------------------------------------------------------
//
// `POST /api/new-devices` (form body): `value=full|internet_only|quarantine`, `approve=<MAC>[,<MAC>...]` (the devices
// the owner confirmed from the preview), `reason`, `permanent=true` (to restrict), `owner_key`, `seq`, `dry_run=1`.
// A device is NEW when it has neither a signed DEVICES.TXT line nor an owner `device_policy` rule; approving one is
// writing an ordinary `device_policy` rule (`full`). The approvals are written FIRST and the setting LAST, so a
// power cut in between leaves every decision as it was. `GET /api/new-devices`: the setting, what the last start
// lost, and the new devices waiting.

/// Who is asking (D-01 "no lockout"): the client address of the request and the DHCP lease table as Mission Control
/// last copied it (`McState::lease_table`).
pub struct Asker<'a> {
    pub peer: [u8; 4],
    pub leases: &'a [arch_aarch64::dhcpd::Lease],
    pub lease_now: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskerKind {
    /// a LAN / Wi-Fi device holding a current lease for the request's address: `devpolicy` applies to it
    Device([u8; 6]),
    /// the management path (`actions::on_mgmt_path`), which `devpolicy` does not govern
    Management,
    Unknown,
}

fn asker_kind(a: &Asker) -> AskerKind {
    if a.peer == [0; 4] {
        return AskerKind::Unknown;
    }
    if let Some(l) = a.leases.iter().find(|l| l.used && l.ip == a.peer && l.expires > a.lease_now) {
        return AskerKind::Device(l.mac);
    }
    if crate::actions::on_mgmt_path(u32::from_be_bytes(a.peer)) { AskerKind::Management } else { AskerKind::Unknown }
}

fn asker_json(k: AskerKind, w: &mut crate::mcstate::JsonBuf) {
    match k {
        AskerKind::Device(m) => {
            w.raw("{\"path\":\"device\",\"mac\":");
            mac_json(w, &m);
            w.raw("}");
        }
        AskerKind::Management => w.raw("{\"path\":\"management\",\"mac\":null}"),
        AskerKind::Unknown => w.raw("{\"path\":\"unknown\",\"mac\":null}"),
    }
}

/// The answer to a write of an owner rule. A dry run also says who is asking (as `/api/new-devices` does), so that the
/// page can warn an owner who is about to restrict the device in their own hand.
pub fn render_outcome(o: &Outcome, a: &Asker, w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let _ = write!(w, "{{\"ok\":true,\"seq\":{},\"dry_run\":{},\"before\":\"{}\",\"after\":\"{}\",\"shadowed_by\":", o.seq, o.seq == 0, o.before, o.after);
    if o.shadowed_by.is_empty() { w.raw("null") } else { w.string(o.shadowed_by) }
    if o.seq == 0 {
        w.raw(",\"asker\":");
        asker_json(asker_kind(a), w);
    }
    w.raw("}");
}

const APPROVE_MAX: usize = arch_aarch64::dhcpd::LEASES;

/// The `approve` field: MAC addresses separated by `,` `;` or a space, each 12 hex digits with optional `:` / `-`
/// between the pairs. Read from the raw body: the list can be longer than one 192-byte form field. Duplicates count
/// once. Err = not such a list (or a zero / multicast address, or more than `APPROVE_MAX`).
fn approve_list(body: &[u8], out: &mut [[u8; 6]; APPROVE_MAX]) -> Result<usize, ()> {
    let s = core::str::from_utf8(body).map_err(|_| ())?;
    let Some(v) = s.split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == "approve").map(|(_, v)| v)) else { return Ok(0) };
    let b = v.as_bytes();
    let (mut i, mut n) = (0usize, 0usize);
    let (mut cur, mut digits) = ([0u8; 6], 0usize);
    loop {
        let ch = match b.get(i) {
            None => None,
            Some(b'%') => {
                let h = |x: Option<&u8>| x.and_then(|x| (*x as char).to_digit(16)).ok_or(());
                let v = h(b.get(i + 1))? * 16 + h(b.get(i + 2))?;
                i += 3;
                Some(v as u8)
            }
            Some(b'+') => {
                i += 1;
                Some(b' ')
            }
            Some(&c) => {
                i += 1;
                Some(c)
            }
        };
        match ch {
            Some(c) if c.is_ascii_hexdigit() => {
                if digits >= 12 {
                    return Err(());
                }
                cur[digits / 2] = cur[digits / 2] << 4 | (c as char).to_digit(16).unwrap_or(0) as u8;
                digits += 1;
            }
            Some(b':' | b'-') if (1..12).contains(&digits) && digits % 2 == 0 => {}
            Some(b',' | b';' | b' ') | None => {
                if digits == 12 {
                    if cur == [0; 6] || cur[0] & 1 != 0 || n >= APPROVE_MAX {
                        return Err(());
                    }
                    if !out[..n].contains(&cur) {
                        out[n] = cur;
                        n += 1;
                    }
                } else if digits != 0 {
                    return Err(());
                }
                cur = [0; 6];
                digits = 0;
                if ch.is_none() {
                    return Ok(n);
                }
            }
            _ => return Err(()),
        }
    }
}

/// Has `m` a signed line or an owner rule (it is not new, and the setting never touches it)?
fn nd_listed(m: &[u8; 6]) -> bool {
    crate::devpolicy::signed_policy(m).is_some() || oj::device_policy(m).is_some()
}

/// Is `m` isolated or quarantined right now (never approved by turning the setting on)?
fn nd_held(m: &[u8; 6]) -> bool {
    crate::actions::isolated(m) || crate::devpolicy::policy_of(m) == Pol::Quarantine
}

/// What `POST /api/new-devices` did (or, for a dry run, would do).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewDev {
    /// the journal seq of the setting's record; 0 for a dry run, or when the setting already had this value
    pub seq: u64,
    pub dry: bool,
    pub before: Pol,
    pub after: Pol,
    pub asker: AskerKind,
    /// `device_policy` rules written for the approved devices (dry run: that would be written)
    pub approvals: usize,
    /// dry run only: why the real request would be refused ("" = it would be accepted)
    pub would_refuse: &'static str,
}

fn jerr(e: oj::JErr) -> &'static str {
    match e {
        oj::JErr::Full => "journal full",
        oj::JErr::TooManyRules => "too many rules",
        oj::JErr::RolledBack => "rolled back: this journal is older than its anchored state — a factory reset is required before new owner changes",
        _ => "storage error",
    }
}

fn nd_append(kind: Kind, op: u8, target: &[u8], value: u8, reason: &str, tag: [u8; 4], ms: u64) -> Result<u64, &'static str> {
    let mut r = oj::rec(kind, op, target, value, reason.as_bytes());
    r.session = u32::from_le_bytes(tag);
    r.ms = ms;
    unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => j.append(&mut **d, r).map_err(jerr),
            _ => Err("no journal"),
        }
    }
}

/// D-01: set the owner's policy for new devices. Every guard of `submit`, then, to restrict:
/// * each approved device must be known (a lease) and not isolated or quarantined;
/// * no lockout: the asking device must have a line or a rule already, or be among the approved ones, or the request
///   must come over the management path; an asker that cannot be identified is refused;
/// * the approvals and the setting must all fit in the journal, else nothing is written;
/// * the approvals are written first, the setting last.
pub fn new_devices(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth, a: &Asker) -> Result<NewDev, &'static str> {
    let (mut b0, mut b1, mut b2, mut b4, mut b5) = ([0u8; 192], [0u8; 192], [0u8; 192], [0u8; 192], [0u8; 192]);
    let value_s = form_get(body, "value", &mut b0).unwrap_or("");
    let reason = form_get(body, "reason", &mut b1).unwrap_or("");
    let permanent = form_get(body, "permanent", &mut b2) == Some("true");
    let seq: u64 = form_get(body, "seq", &mut b4).and_then(|v| v.parse().ok()).unwrap_or(0);
    let dry = form_get(body, "dry_run", &mut b5) == Some("1");
    let tag = crate::mcauth::session_tag(c.session);
    if unsafe { (*core::ptr::addr_of!(J)).is_none() } {
        install_ram(&[0u8; 32]);
    }
    let no = |why: &'static str| refuse(c, why).map(|_| NewDev { seq: 0, dry, before: Pol::Full, after: Pol::Full, asker: AskerKind::Unknown, approvals: 0, would_refuse: "" });
    if !origin_ok(c.origin, c.host) {
        return no("origin");
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return no("csrf");
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return no("rate limited: at most 20 writes a minute per session");
    }
    if !crate::actions::accept_seq(tag, seq) {
        return no("replay");
    }
    let after = match value_s {
        "full" => Pol::Full,
        "internet_only" => Pol::InternetOnly,
        "quarantine" => Pol::Quarantine,
        _ => return no("value: full | internet_only | quarantine"),
    };
    if reason.trim().len() < 3 {
        return no("reason required");
    }
    let mut macs = [[0u8; 6]; APPROVE_MAX];
    let Ok(na) = approve_list(body, &mut macs) else { return no("approve: MAC addresses separated by commas") };
    let macs = &macs[..na];
    let before = crate::devpolicy::new_device_policy();
    let asker = asker_kind(a);
    let need = macs.iter().filter(|m| !nd_listed(m)).count();
    // no lockout: after this step the asking device is not new (it has a line or a rule, or is approved now)
    let asker_ok = match asker {
        AskerKind::Management => true,
        AskerKind::Device(m) => nd_listed(&m) || macs.contains(&m),
        AskerKind::Unknown => false,
    };
    let would = if after == Pol::Full {
        if na > 0 { "approve: only when the setting restricts new devices" } else { "" }
    } else if macs.iter().any(|m| !a.leases.iter().any(|l| l.used && l.mac == *m)) {
        "approve: not a known device (no lease): give it a device_policy rule instead"
    } else if macs.iter().any(nd_held) {
        "approve: an isolated or quarantined device is never approved by this step"
    } else if !asker_ok {
        "lockout: approve the device you are using, or use the management path (the asking device must be known by its lease)"
    } else if !unsafe { (*core::ptr::addr_of!(J)).as_ref().is_some_and(|j| j.room_for(need + oj::new_devices().is_none() as usize)) } {
        "too many rules: the approvals and the setting do not all fit in the journal (nothing was changed)"
    } else {
        ""
    };
    let out = NewDev { seq: 0, dry, before, after, asker, approvals: need, would_refuse: would };
    if dry {
        return Ok(out);
    }
    if !would.is_empty() {
        return no(would);
    }
    if after != Pol::Full && !permanent {
        return no("permanent=true required");
    }
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return no("re-authentication failed");
    }
    // the approvals FIRST: a power cut before the setting lands leaves every device exactly as it was
    let mut wrote = 0usize;
    for m in macs.iter().filter(|m| !nd_listed(m)) {
        if let Err(why) = nd_append(Kind::DevicePolicy, OP_SET, m, Pol::Full as u8, reason, tag, c.now_ms) {
            return no(if wrote == 0 { why } else { "storage error part-way: some approvals were written (see the rules), the setting was NOT changed" });
        }
        wrote += 1;
    }
    // the setting LAST (full = the rule is removed: absent and full are the same thing)
    let set = match (after, oj::new_devices()) {
        (Pol::Full, None) => Ok(0),
        (Pol::Full, Some(_)) => nd_append(Kind::NewDevices, OP_REMOVE, oj::NEW_DEVICES_TARGET, 0, reason, tag, c.now_ms),
        (p, cur) if cur == Some(p as u8) => Ok(0),
        (p, _) => nd_append(Kind::NewDevices, OP_SET, oj::NEW_DEVICES_TARGET, p as u8, reason, tag, c.now_ms),
    };
    match set {
        Ok(seq) => {
            crate::devpolicy::reset_new();
            Ok(NewDev { seq, ..out })
        }
        Err(why) => no(if wrote == 0 { why } else { "storage error part-way: some approvals were written (see the rules), the setting was NOT changed" }),
    }
}

fn mac_json(w: &mut crate::mcstate::JsonBuf, m: &[u8; 6]) {
    use core::fmt::Write;
    let _ = write!(w, "\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\"", m[0], m[1], m[2], m[3], m[4], m[5]);
}

/// The answer to `POST /api/new-devices`. A dry run carries the preview: every known device (the lease table: current
/// leases and those seen earlier), whether the setting would touch it and whether this request approves it.
pub fn render_new_dev(o: &NewDev, body: &[u8], a: &Asker, w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let _ = write!(w, "{{\"ok\":true,\"dry_run\":{},\"seq\":{},\"before\":\"{}\",\"after\":\"{}\",\"approvals\":{},\"asker\":", o.dry, o.seq, o.before.name(), o.after.name(), o.approvals);
    asker_json(o.asker, w);
    if !o.dry {
        w.raw("}");
        return;
    }
    w.raw(",\"would_refuse\":");
    if o.would_refuse.is_empty() { w.raw("null") } else { w.string(o.would_refuse) }
    let mut macs = [[0u8; 6]; APPROVE_MAX];
    let na = approve_list(body, &mut macs).unwrap_or(0);
    w.raw(",\"devices\":[");
    let mut k = 0;
    for l in a.leases.iter().filter(|l| l.used) {
        let m = w.mark();
        let (pol, basis) = crate::devpolicy::policy_basis(&l.mac);
        let isolated = crate::actions::isolated(&l.mac);
        // listed = a line or a rule: the setting does not touch it; held = never approved here; new = it would be restricted
        let state = if nd_held(&l.mac) { "held" } else if nd_listed(&l.mac) { "listed" } else { "new" };
        w.raw(if k > 0 { ",{\"mac\":" } else { "{\"mac\":" });
        mac_json(w, &l.mac);
        let _ = write!(w, ",\"ip\":\"{}.{}.{}.{}\",\"active\":{},\"private_mac\":{},\"policy\":\"{}\",\"policy_basis\":\"{}\",\"isolated\":{},\"state\":\"{}\",\"approve\":{},\"asker\":{}}}",
            l.ip[0], l.ip[1], l.ip[2], l.ip[3], l.expires > a.lease_now, arch_aarch64::dhcpd::mac_is_private(&l.mac), pol.name(), basis.name(), isolated, state,
            macs[..na].contains(&l.mac), o.asker == AskerKind::Device(l.mac));
        if w.overflow {
            w.rewind(m);
            break;
        }
        k += 1;
    }
    let _ = write!(w, "],\"count\":{}}}", k);
}

/// `GET /api/new-devices`: the setting, what the last start lost (rule 6: reported, never silent), and the new
/// restricted devices seen (one notice each, RAM only, bounded: `devpolicy::note_new`).
pub fn render_new_devices(w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let rp = unsafe { LAST_REPLAY };
    let refused = crate::devpolicy::info().file == 2;
    let setting = crate::devpolicy::new_device_policy();
    let _ = write!(w, "{{\"setting\":\"{}\",\"journal_damaged\":{},\"journal_rollback\":{},\"devices_file_refused\":{},\"warning\":", setting.name(), rp.damaged, rp.rollback, refused);
    match (rp.rollback, rp.damaged, refused) {
        (true, _, _) => w.string("an older copy of the owner journal was restored: no owner rule is applied, and this setting is off, until a factory reset"),
        (_, true, _) => w.string("the owner journal was damaged at the last start: the rules after the damage are lost. A device whose rule was lost is treated as new; if this setting was lost, new devices get full access again. Check both."),
        (_, _, true) if setting != Pol::Full => w.string("the signed DEVICES.TXT was refused: the devices it listed are treated as new"),
        _ => w.raw("null"),
    }
    w.raw(",\"waiting\":[");
    let now = crate::devpolicy::seen_now_ms();
    let mut k = 0;
    crate::devpolicy::for_each_new(&mut |e: &crate::devpolicy::Seen| {
        w.raw(if k > 0 { ",{\"mac\":" } else { "{\"mac\":" });
        mac_json(w, &e.mac);
        let _ = write!(w, ",\"policy\":\"{}\",\"private_mac\":{},\"seen_s_ago\":{},\"alert_offered\":{}}}", e.pol.name(), arch_aarch64::dhcpd::mac_is_private(&e.mac), now.saturating_sub(e.ms) / 1000, e.alerted);
        k += 1;
    });
    let _ = write!(w, "],\"more\":{}}}", crate::devpolicy::new_more());
}

/// Why an owner's allow or block of `name` changes nothing ("" = it takes effect). `v` = Shield's decision without the
/// owner's rules. The preview and the list of rules both ask here, so they say the same.
fn shield_shadow(kind: Kind, v: crate::shield::Verdict, name: &[u8]) -> &'static str {
    use crate::shield as sh;
    if sh::before_rules(v) {
        "Shield decides this name before the owner's rules"
    } else if kind == Kind::ShieldBlock && v == sh::Verdict::AllowRule {
        "signed allow list, or a temporary exception"
    } else if kind == Kind::ShieldAllow && (crate::ioc::domain_listed(name) || sh::cat_malicious(sh::category_of(name))) {
        "confirmed malicious (threat-intel IOC or malware / phishing list)"
    } else {
        ""
    }
}

/// `GET /api/owner-rules`
pub fn render(w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let (persistent, rp) = unsafe { (PERSISTENT, LAST_REPLAY) };
    // D-RPMB: `rollback` = an older copy of the journal was restored (owner rules from it are not applied; a factory
    // reset recovers); `anchor` = none | verified | caught_up | first | faulted
    let anchor = ["none", "verified", "caught_up", "first", "faulted"].get(rp.anchor as usize).copied().unwrap_or("none");
    let _ = write!(w, "{{\"persistent\":{},\"journal\":{{\"records\":{},\"damaged\":{},\"full\":{},\"rollback\":{},\"unknown\":{},\"anchor\":\"{}\"}},\"rules\":[", persistent, rp.records, rp.damaged, rp.full, rp.rollback, rp.unknown, anchor);
    let mut first = true;
    oj::for_each(&mut |r: &oj::Rule| {
        if !first {
            w.raw(",");
        }
        first = false;
        let t = &r.target[..r.tlen as usize];
        let gone = r.kind == Kind::DevicePolicy as u8 && t.len() == 7;
        let _ = write!(w, "{{\"seq\":{},\"kind\":\"{}\",\"target\":", r.seq, if gone { "wifi_removed" } else { kind_name(r.kind) });
        match Kind::from_u8(r.kind) {
            Some(Kind::DevicePolicy) | Some(Kind::ShieldProfile) if t.len() == 6 || gone => {
                let _ = write!(w, "\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\"", t[0], t[1], t[2], t[3], t[4], t[5]);
            }
            _ => w.string(core::str::from_utf8(t).unwrap_or("")),
        }
        let (value, effective, shadow): (&str, bool, &str) = match Kind::from_u8(r.kind) {
            Some(Kind::DevicePolicy) if gone => ("true", true, ""),
            Some(Kind::DevicePolicy) => {
                let v = Pol::from_u8(r.value).unwrap_or(Pol::Full);
                let mut m = [0u8; 6];
                m.copy_from_slice(&t[..6]);
                let eff = crate::devpolicy::policy_of(&m) == v;
                (v.name(), eff, if eff { "" } else { "signed DEVICES.TXT line (pinned)" })
            }
            Some(Kind::ShieldProfile) => {
                let v = ShieldProfile::from_u8(r.value).unwrap_or(ShieldProfile::Standard);
                let mut m = [0u8; 6];
                m.copy_from_slice(&t[..6]);
                let eff = crate::devpolicy::shield_profile(&m) == v;
                (v.name(), eff, if eff { "" } else { "signed DEVICES.TXT line (pinned)" })
            }
            Some(Kind::NewDevices) => (Pol::from_u8(r.value).unwrap_or(Pol::Full).name(), true, ""),
            k => {
                let k = k.unwrap_or(Kind::ShieldBlock);
                let sh = shield_shadow(k, crate::shield::decide(t), t);
                (if k == Kind::ShieldAllow { "allow" } else { "block" }, sh.is_empty(), sh)
            }
        };
        let _ = write!(w, ",\"value\":\"{}\",\"effective\":{},\"shadowed_by\":", value, effective);
        if shadow.is_empty() { w.raw("null") } else { w.string(shadow) }
        w.raw("}");
    });
    // G47: owner device labels (cosmetic, always effective)
    oj::for_each_label(&mut |l: &oj::Label| {
        if !first {
            w.raw(",");
        }
        first = false;
        let m = l.mac;
        let _ = write!(w, "{{\"seq\":{},\"kind\":\"device_label\",\"target\":\"{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\",\"value\":", l.seq, m[0], m[1], m[2], m[3], m[4], m[5]);
        w.string(core::str::from_utf8(&l.label[..l.len as usize]).unwrap_or(""));
        w.raw(",\"effective\":true,\"shadowed_by\":null}");
    });
    w.raw("],\"refused\":[");
    let n = unsafe { RHEAD };
    for (k, i) in (n.saturating_sub(16)..n).rev().enumerate() {
        let r = unsafe { REFUSED[i % 16] };
        let _ = write!(w, "{}{{\"ms\":{},\"session\":\"{:02x}{:02x}{:02x}{:02x}\",\"why\":", if k > 0 { "," } else { "" }, r.ms, r.session[0], r.session[1], r.session[2], r.session[3]);
        w.string(r.why);
        w.raw("}");
    }
    w.raw("]}");
}

/// The change of the owner key whose new key is being stretched: (connection, its request, its session).
static mut CHANGE: Option<(usize, [u8; 32], [u8; 4])> = None;
/// What `rotate_ready` found for the request that is answered next, in the same pass.
static mut ANSWER: Option<Result<crate::mcauth::Owner, &'static str>> = None;

/// A cloud machine, or a device whose storage did not come up: the owner would think that a key somebody else knows is gone.
const NOT_KEPT: &str = "nothing was changed: this machine has no storage that keeps a new key over a restart, and then the old one would be valid again. Its key is the one that came with its image (OWNER.TXT)";
/// The guards of a change of the owner key, each asked once per request: origin, CSRF, rate, replay, a reason,
/// storage that lasts, `permanent=true`, a new key of 16-128 characters, and the CURRENT key. Gives (the new key, the reason).
#[optimize(size)] fn rotate_guards<'k, 'w>(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth, nk: &'k mut [u8; 192], why: &'w mut [u8; 192]) -> Result<(&'k str, &'w str), &'static str> {
    let (mut b3, mut b4) = ([0u8; 192], [0u8; 192]);
    let new_key = form_get(body, "new_owner_key", nk).unwrap_or("").trim();
    let reason = form_get(body, "reason", why).unwrap_or("");
    let permanent = form_get(body, "permanent", &mut b3) == Some("true");
    let seq: u64 = form_get(body, "seq", &mut b4).and_then(|v| v.parse().ok()).unwrap_or(0);
    let tag = crate::mcauth::session_tag(c.session);
    if !origin_ok(c.origin, c.host) {
        return Err("origin");
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return Err("csrf");
    }
    if !persistent() {
        return Err(NOT_KEPT);
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return Err("rate limited: at most 20 writes a minute per session");
    }
    if !crate::actions::accept_seq(tag, seq) {
        return Err("replay");
    }
    if reason.trim().len() < 3 {
        return Err("reason required");
    }
    if !permanent {
        return Err("permanent=true required");
    }
    const NEW: &str = "new_owner_key: 16-128 characters, different from the current key";
    if new_key.len() < 16 || new_key.len() > 128 {
        return Err(NEW);
    }
    let mut b0 = [0u8; 192]; // the current key: decoded last, wiped before anything else returns
    let key = form_get(body, "owner_key", &mut b0).unwrap_or("").trim();
    let same = new_key == key;
    let known = !same && auth.reauth(tag, key.as_bytes(), c.now_ms);
    hal::wpaauth::wipe(&mut b0);
    if !known {
        return Err(if same { NEW } else { "re-authentication failed" });
    }
    Ok((new_key, reason))
}

/// `POST /api/owner-key` on connection `who`, before it is answered. `false`: keep the request, its new key is being
/// stretched; ask again when `Auth::busy_for` says so. `true`: answer it now (`rotate_owner_key` knows the rest).
#[optimize(size)]
pub fn rotate_ready(who: usize, c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth, salt: Option<[u8; 16]>) -> bool {
    let (change, answer) = unsafe { (&mut *core::ptr::addr_of_mut!(CHANGE), &mut *core::ptr::addr_of_mut!(ANSWER)) };
    *answer = None;
    if !crate::mcauth::bind_ready() || !auth.check(c.session, c.now_ms) {
        return true;
    }
    let (digest, tag) = (boot_abi::sha256::digest(body), crate::mcauth::session_tag(c.session));
    if let Some(k) = change.take_if(|k| k.0 == who) {
        let done = auth.store_take(who);
        if (k.1, k.2) == (digest, tag) {
            *answer = Some(done.ok_or("the new key was not ready: nothing was changed, try again"));
            return true;
        }
    }
    let (mut b1, mut b2) = ([0u8; 192], [0u8; 192]);
    let begun = rotate_guards(c, body, auth, &mut b1, &mut b2).and_then(|(new, _)| {
        let salt = salt.ok_or("no entropy for a new salt")?;
        if auth.store_begin(who, new.as_bytes(), salt, c.now_ms) { Ok(()) } else { Err("another change of the owner key is running: try again") }
    });
    hal::wpaauth::wipe(&mut b1);
    match begun {
        Ok(()) => *change = Some((who, digest, tag)),
        Err(why) => *answer = Some(Err(why)),
    }
    begun.is_err()
}

/// G28 owner-key rotation (`POST /api/owner-key`): the owner replaces the Mission Control owner key. Same guards as
/// every owner write + re-authentication with the CURRENT key + `permanent=true` (`rotate_guards`). The device stores
/// only a fresh salt and a verifier (never the key) as a sealed journal record, swaps the live verifier and ends EVERY
/// session. The verifier is stretched and bound to this device (`rotate_ready` began it); a device without a secret of
/// its own keeps the plain form. The record names the OWNER.TXT it replaced, so re-flashing OWNER.TXT still recovers.
pub fn rotate_owner_key(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth, salt: Option<[u8; 16]>) -> Result<u64, &'static str> {
    let tag = crate::mcauth::session_tag(c.session);
    let (mut b1, mut b2) = ([0u8; 192], [0u8; 192]);
    let (owner, reason) = if crate::mcauth::bind_ready() {
        let owner = unsafe { (*core::ptr::addr_of_mut!(ANSWER)).take() }.unwrap_or(Err("the new key was not ready: nothing was changed, try again"))?;
        (owner, form_get(body, "reason", &mut b2).unwrap_or(""))
    } else {
        if auth.stretched() {
            return Err("this owner key is bound to a secret this device does not have: nothing was changed"); // the plain form would take its protection away
        }
        let next = rotate_guards(c, body, auth, &mut b1, &mut b2).and_then(|(new, reason)| {
            let salt = salt.ok_or("no entropy for a new salt")?;
            Ok((crate::mcauth::Owner::plain(salt, crate::mcauth::verifier_for(&salt, new.as_bytes())), reason))
        });
        hal::wpaauth::wipe(&mut b1); // also when it was refused
        next?
    };
    let mut t = [0u8; oj::TARGET_MAX];
    t[..16].copy_from_slice(&owner.salt);
    t[16..48].copy_from_slice(&owner.verifier);
    t[48..64].copy_from_slice(&crate::ownerjournal::owner_file_hash()[..16]);
    let mut r = if owner.iterations == 0 {
        oj::rec(Kind::OwnerKey, oj::OP_SET, &t, 0, reason.as_bytes())
    } else {
        // `effective_owner` reads the count from the first four bytes, the owner's reason stands behind them
        let mut why = [0u8; oj::REASON_MAX];
        let n = reason.len().min(why.len() - 4);
        why[..4].copy_from_slice(&owner.iterations.to_le_bytes());
        why[4..4 + n].copy_from_slice(&reason.as_bytes()[..n]);
        oj::rec(Kind::OwnerKey2, oj::OP_SET, &t, 2, &why[..4 + n])
    };
    r.session = u32::from_le_bytes(tag);
    r.ms = c.now_ms;
    let res = unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => j.append(&mut **d, r),
            _ => return Err("no journal: the rotation would not survive a reboot"),
        }
    };
    match res {
        Ok(seq) => {
            // every session ends (the browser that rotated signs in again with the new key)
            auth.replace(Some(owner));
            Ok(seq)
        }
        Err(oj::JErr::Full) => Err("journal full"),
        Err(oj::JErr::RolledBack) => Err("rolled back: this journal is older than its anchored state — a factory reset is required before new owner changes"),
        Err(_) => Err("storage error"),
    }
}

/// Set by an accepted factory reset: the AP loop reboots once the HTTP response has gone out.
static mut RESET_REBOOT: bool = false;
pub fn take_reset_reboot() -> bool {
    unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(RESET_REBOOT), false) }
}

/// Factory reset (Phase 7): `POST /api/factory-reset` with `confirm=ERASE`, a reason, `permanent=true` and
/// re-authentication with the owner key, behind the owner-write guards (origin, CSRF, rate, replay). It only
/// appends a `FactoryReset` record to the sealed journal and asks for a reboot: the wipe itself runs at the
/// next boot (`factoryreset::run`), before anything is served, so it is the same code path after a power cut.
/// Authorised by an owner-signed envelope (R6 = D), not the owner token; `confirm=ERASE`, reason, permanent stay.
/// Erased: owner rules / Shield profiles / alert hook / owner-key rotation (the journal), the sealed evidence
/// log, the sealed snapshot (both A/B slots), the artifact manifest (packs fall back to the signed image).
/// Kept: the boot slots, the signed POLICY.TXT / WAN.TXT, the label credential (OWNER.TXT), the device key and
/// every anti-rollback floor — a reset device is the shipped device, never a downgraded one.
pub fn factory_reset(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<u64, &'static str> {
    let (mut b1, mut b2, mut b3, mut b4) = ([0u8; 192], [0u8; 192], [0u8; 192], [0u8; 192]);
    let confirm = form_get(body, "confirm", &mut b1).unwrap_or("");
    let reason = form_get(body, "reason", &mut b2).unwrap_or("");
    let permanent = form_get(body, "permanent", &mut b3) == Some("true");
    let seq: u64 = form_get(body, "seq", &mut b4).and_then(|v| v.parse().ok()).unwrap_or(0);
    let tag = crate::mcauth::session_tag(c.session);
    if !origin_ok(c.origin, c.host) {
        return Err("origin");
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return Err("csrf");
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return Err("rate limited: at most 20 writes a minute per session");
    }
    if !crate::actions::accept_seq(tag, seq) {
        return Err("replay");
    }
    if confirm != "ERASE" {
        return Err("confirm=ERASE required");
    }
    if reason.trim().len() < 3 {
        return Err("reason required");
    }
    if !permanent {
        return Err("permanent=true required");
    }
    // R6 = D (operator 2026-11-12): authorised ONLY by an owner-signed HQMGMT1 envelope (OWNER_FACTORY_RESET, bound
    // to this device, this boot and a fresh sequence; nothing else). The owner token no longer authorises it.
    let mut env = [0u8; hal::mgmtabi::ENV_LEN];
    let given = crate::mgmtenv::from_form(body, &mut env);
    crate::mgmtenv::authorise(hal::mgmtabi::OWNER_FACTORY_RESET, 0, 0, &[0; 32], if given { &env[..] } else { &[] }, tag, c.now_ms)?;
    if unsafe { !PERSISTENT } {
        return Err("no persistent journal: nothing durable to erase (a reboot already forgets every owner change)");
    }
    let mut r = oj::rec(Kind::FactoryReset, oj::OP_SET, b"erase", 0, reason.as_bytes());
    r.session = u32::from_le_bytes(tag);
    r.ms = c.now_ms;
    let res = unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => j.append(&mut **d, r),
            _ => return Err("no journal"),
        }
    };
    match res {
        Ok(seq) => {
            auth.replace(None); // every session ends now; the device reboots into the wipe
            unsafe { RESET_REBOOT = true };
            Ok(seq)
        }
        Err(oj::JErr::Full) => Err("journal full"),
        Err(oj::JErr::RolledBack) => Err("rolled back: this journal is older than its anchored state — a factory reset is required before new owner changes"),
        Err(_) => Err("storage error"),
    }
}

/// Set by an accepted owner reboot (G49, ADR 0058 "Apply now"): the AP loop reboots once the response has gone out.
static mut OWNER_REBOOT: bool = false;
pub fn take_owner_reboot() -> bool {
    unsafe { core::mem::replace(&mut *core::ptr::addr_of_mut!(OWNER_REBOOT), false) }
}

fn hexn<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.trim().as_bytes();
    if s.len() != 2 * N {
        return None;
    }
    let mut o = [0u8; N];
    for (i, b) in o.iter_mut().enumerate() {
        *b = u8::from_str_radix(core::str::from_utf8(&s[2 * i..2 * i + 2]).ok()?, 16).ok()?;
    }
    Some(o)
}

/// ADR 0058 D3 `POST /api/anchor/enroll` (public_key, proof) and `POST /api/anchor/rotate` (public_key, proof,
/// generation, signature, envelope): owner-write guards; enroll + re-authentication (proof of possession), rotate +
/// an owner-signed HQMGMT1 envelope (R6 = D) instead of the owner token. Enroll is one-shot (initial provisioning, operator
/// 2026-11-10 rule 3); afterwards only a rotation signed by the enrolled key. The device verifies every signature;
/// the session only decides whether to try. Returns the owner-key generation now in force.
pub fn anchor_set(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth, rotate: bool) -> Result<u64, &'static str> {
    let (mut b1, mut b2, mut b3, mut b4, mut b5) = ([0u8; 192], [0u8; 192], [0u8; 192], [0u8; 192], [0u8; 192]);
    let pk = form_get(body, "public_key", &mut b1).and_then(hexn::<32>);
    let proof = form_get(body, "proof", &mut b2).and_then(hexn::<64>);
    let seq: u64 = form_get(body, "seq", &mut b3).and_then(|v| v.parse().ok()).unwrap_or(0);
    let gen: Option<u64> = form_get(body, "generation", &mut b4).and_then(|v| v.parse().ok());
    let sig = form_get(body, "signature", &mut b5).and_then(hexn::<64>);
    let tag = crate::mcauth::session_tag(c.session);
    if !origin_ok(c.origin, c.host) {
        return refuse(c, "origin").map(|_| 0);
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return refuse(c, "csrf").map(|_| 0);
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return refuse(c, "rate limited: at most 20 writes a minute per session").map(|_| 0);
    }
    if !crate::actions::accept_seq(tag, seq) {
        return refuse(c, "replay").map(|_| 0);
    }
    let (Some(pk), Some(proof)) = (pk, proof) else { return refuse(c, "public_key (64 hex) and proof (128 hex) required").map(|_| 0) };
    let rot = if rotate {
        match (gen, sig) {
            (Some(g), Some(s)) => Some((g, s)),
            _ => return refuse(c, "generation and signature (128 hex) required").map(|_| 0),
        }
    } else {
        None
    };
    match rot {
        // R6 = D (operator 2026-11-12): a rotation is authorised ONLY by an owner-signed HQMGMT1 envelope (ANCHOR_ROTATE)
        // bound to the CURRENT owner key (arg = its fingerprint) and the NEW one (digest = SHA-256 of it) and the
        // rotation generation — on top of the HQROT1 signature the anchor verifies. The owner token is not consulted.
        Some((g, _)) => {
            let cur = crate::anchor::owner().map_or(0, |k| crate::mgmtenv::fp8(&k));
            let mut env = [0u8; hal::mgmtabi::ENV_LEN];
            let given = crate::mgmtenv::from_form(body, &mut env);
            if let Err(why) = crate::mgmtenv::authorise(hal::mgmtabi::ANCHOR_ROTATE, cur, g, &boot_abi::sha256::digest(&pk), if given { &env[..] } else { &[] }, tag, c.now_ms) {
                return refuse(c, why).map(|_| 0);
            }
        }
        // first enrollment (ADR 0058 D3, one-shot): no K_own exists yet to sign an envelope — the HQENR1 proof of
        // possession of the new key is the authority, behind the owner token re-authentication (accepted design)
        None => {
            if !auth.reauth_form(c.session, body, c.now_ms) {
                return refuse(c, "re-authentication failed").map(|_| 0);
            }
        }
    }
    #[cfg(all(feature = "cm5", feature = "p15-write"))]
    {
        let r = crate::anchor::set_owner(&pk, &proof, rot);
        let fp = u32::from_be_bytes([pk[0], pk[1], pk[2], pk[3]]);
        let mut reason = [0u8; 64];
        let rl = {
            use core::fmt::Write;
            let mut w = crate::mcstate::JsonBuf::new(&mut reason);
            let _ = write!(w, "{} owner key {:08x}", if rotate { "rotate" } else { "enroll" }, fp);
            w.len
        };
        let _ = audit_artifact("anchor", if r.is_ok() { 1 } else { 2 }, &reason[..rl], tag, c.now_ms);
        arch_aarch64::_print(format_args!(" [ANCHOR] owner key {} {:08x}…: {:?}\n", if rotate { "rotation" } else { "enrollment" }, fp, r));
        return match r {
            Ok(g) => Ok(g),
            Err(e) => refuse(c, e).map(|_| 0),
        };
    }
    #[allow(unreachable_code)]
    {
        let _ = (pk, proof, rot);
        refuse(c, "no DataVolume: nothing can be pinned on this device").map(|_| 0)
    }
}

/// ADR 0059 step 3: `POST /api/config/confirm` (commit the trial now) and `/api/config/rollback` (the previous
/// bundle for the next boot): reason + permanent=true behind the owner-write guards (session, Origin, CSRF, rate,
/// sequence) — the transport gate — and (R6 = D) an `envelope` signed by the enrolled owner key that binds the bundle
/// in force: the ONLY authority for the change (the owner token re-authentication no longer is).
pub fn config_action(c: &Ctx, body: &[u8], confirm: bool) -> Result<u64, &'static str> {
    let (mut b1, mut b2, mut b3) = ([0u8; 192], [0u8; 192], [0u8; 192]);
    let reason = form_get(body, "reason", &mut b1).unwrap_or("");
    let permanent = form_get(body, "permanent", &mut b2) == Some("true");
    let seq: u64 = form_get(body, "seq", &mut b3).and_then(|v| v.parse().ok()).unwrap_or(0);
    let tag = crate::mcauth::session_tag(c.session);
    if !origin_ok(c.origin, c.host) {
        return refuse(c, "origin").map(|_| 0);
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return refuse(c, "csrf").map(|_| 0);
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return refuse(c, "rate limited: at most 20 writes a minute per session").map(|_| 0);
    }
    if !crate::actions::accept_seq(tag, seq) {
        return refuse(c, "replay").map(|_| 0);
    }
    if reason.trim().len() < 3 {
        return refuse(c, "reason required").map(|_| 0);
    }
    if !permanent {
        return refuse(c, "permanent=true required").map(|_| 0);
    }
    // R6 = D (hard switch, operator 2026-11-12): the owner token no longer authorises a change — no re-authentication
    // here, an `owner_key` field is ignored. The change is authorised ONLY by the owner-signed envelope (form field
    // `envelope`, 312 hex = HQMGMT1, bound to this device, this boot, a fresh sequence and the bundle in force),
    // verified by the management ABI: the same decision and journal record as `hsh`. The session guards above only
    // gate the transport. A missing / malformed field is passed on as "no envelope", so the refusal is journaled too.
    #[cfg_attr(not(feature = "mcserve"), allow(unused_mut, unused_variables))]
    let mut env = [0u8; hal::mgmtabi::ENV_LEN];
    #[cfg(feature = "mcserve")]
    let env_given = body
        .split(|&b| b == b'&')
        .find_map(|kv| kv.strip_prefix(b"envelope="))
        .is_some_and(|v| crate::mgmtenv::unhex(v, &mut env));
    let msg = if confirm { hal::mgmtabi::CFG_CONFIRM } else { hal::mgmtabi::CFG_ROLLBACK };
    #[cfg_attr(not(feature = "mcserve"), allow(unused_mut))]
    let mut rec = [0u8; hal::mgmtabi::ACT_LEN];
    #[cfg(feature = "mcserve")]
    let (res, n) = crate::mgmtabi::dispatch(msg, hal::mgmtabi::ROLE_VIEW, tag, c.now_ms, 0, if env_given { &env[..] } else { &[] }, &mut rec);
    // builds without Mission Control's server have no envelope verifier: nothing can authorise a change (fail closed)
    #[cfg(not(feature = "mcserve"))]
    let (res, n) = {
        let _ = (msg, tag, &env);
        (hal::mgmtabi::R_UNAVAILABLE, 0)
    };
    if res != hal::mgmtabi::R_OK || n != hal::mgmtabi::ACT_LEN {
        return refuse(c, "management service unavailable").map(|_| 0);
    }
    let a = hal::mgmtabi::Act::decode(&rec);
    if a.ok {
        Ok(a.generation)
    } else {
        // the reason is the envelope / cfgd / upload refusal, as one of the static strings Mission Control shows
        let why = a.reason_str();
        #[cfg(feature = "mcserve")]
        if let Some(r) = crate::mgmtenv::REASONS.iter().find(|r| **r == why) {
            return refuse(c, r).map(|_| 0);
        }
        refuse(c, if why.starts_with("no configuration store") { "no configuration store on this device" } else if why.starts_with("no configuration on trial") { "no configuration on trial" } else if why.starts_with("no configuration bundle") { "no configuration bundle in force" } else { "refused by cfgd" }).map(|_| 0)
    }
}

/// ADR 0073 D7 e: `POST /api/wifi/calibrate` — "calibrate now". A reason + the owner-write guards (origin, CSRF, rate,
/// replay). It only queues an operator trigger on the ARI driver: the regulatory guard, the rate limit, cooldowns, the
/// running-scan guard and verify-or-roll-back all still apply, so no re-authentication (unlike a reboot). The run and its
/// outcome are recorded in the calibration log (`GET /api/wifi/calibration`).
pub fn wifi_calibrate(c: &Ctx, body: &[u8]) -> Result<(), &'static str> {
    let (mut b0, mut b1) = ([0u8; 192], [0u8; 192]);
    let reason = form_get(body, "reason", &mut b0).unwrap_or("");
    let seq: u64 = form_get(body, "seq", &mut b1).and_then(|v| v.parse().ok()).unwrap_or(0);
    let tag = crate::mcauth::session_tag(c.session);
    if !origin_ok(c.origin, c.host) {
        return refuse(c, "origin").map(|_| ());
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return refuse(c, "csrf").map(|_| ());
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return refuse(c, "rate limited: at most 20 writes a minute per session").map(|_| ());
    }
    if !crate::actions::accept_seq(tag, seq) {
        return refuse(c, "replay").map(|_| ());
    }
    if reason.trim().len() < 3 {
        return refuse(c, "reason required").map(|_| ());
    }
    match crate::aridrv::drv() {
        Some(d) => {
            d.request();
            arch_aarch64::_print(format_args!(" [OWNER] Wi-Fi calibration requested by the owner ({})\n", reason.trim()));
            Ok(())
        }
        None => refuse(c, "adaptive radio is not running on this device").map(|_| ()),
    }
}

/// G49: `POST /api/reboot` — reason + `permanent=true` + re-authentication, behind the owner-write guards (origin,
/// CSRF, rate, replay). A plain restart: nothing is erased; staged configuration (A/B store) applies on the way up.
pub fn reboot(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<(), &'static str> {
    let (mut b1, mut b2, mut b3) = ([0u8; 192], [0u8; 192], [0u8; 192]);
    let reason = form_get(body, "reason", &mut b1).unwrap_or("");
    let permanent = form_get(body, "permanent", &mut b2) == Some("true");
    let seq: u64 = form_get(body, "seq", &mut b3).and_then(|v| v.parse().ok()).unwrap_or(0);
    let tag = crate::mcauth::session_tag(c.session);
    if !origin_ok(c.origin, c.host) {
        return refuse(c, "origin").map(|_| ());
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return refuse(c, "csrf").map(|_| ());
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return refuse(c, "rate limited: at most 20 writes a minute per session").map(|_| ());
    }
    if !crate::actions::accept_seq(tag, seq) {
        return refuse(c, "replay").map(|_| ());
    }
    if reason.trim().len() < 3 {
        return refuse(c, "reason required").map(|_| ());
    }
    if !permanent {
        return refuse(c, "permanent=true required").map(|_| ());
    }
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return refuse(c, "re-authentication failed").map(|_| ());
    }
    arch_aarch64::_print(format_args!(" [OWNER] reboot requested by the owner ({}) — restarting in 2 s\n", reason.trim()));
    unsafe { OWNER_REBOOT = true };
    Ok(())
}

/// ADR 0065 S4, BENCH ONLY (feature `wifi-inject`): `POST /api/bench/wifi-inject` — kind (cmd53-stall | bus-fault |
/// wpa-station-m2 | wpa-fault | wpa-state-corrupt | bus-read-wpa), sta (aa:bb:cc:dd:ee:ff, for wpa-station-m2), reason, seq, owner_key. The same guards
/// as the owner reboot: origin, CSRF, rate, replay, a reason, owner re-authentication.
#[cfg(feature = "wifi-inject")]
pub fn wifi_inject(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<&'static str, &'static str> {
    let (mut b0, mut b1, mut b2, mut b3, mut b4) = ([0u8; 192], [0u8; 192], [0u8; 192], [0u8; 192], [0u8; 192]);
    let reason = form_get(body, "reason", &mut b1).unwrap_or("");
    let kind = form_get(body, "kind", &mut b2).unwrap_or("");
    let sta_s = form_get(body, "sta", &mut b3).unwrap_or("");
    let seq: u64 = form_get(body, "seq", &mut b4).and_then(|v| v.parse().ok()).unwrap_or(0);
    let tag = crate::mcauth::session_tag(c.session);
    if !origin_ok(c.origin, c.host) {
        return refuse(c, "origin").map(|_| "");
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return refuse(c, "csrf").map(|_| "");
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return refuse(c, "rate limited: at most 20 writes a minute per session").map(|_| "");
    }
    if !crate::actions::accept_seq(tag, seq) {
        return refuse(c, "replay").map(|_| "");
    }
    if reason.trim().len() < 3 {
        return refuse(c, "reason required").map(|_| "");
    }
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return refuse(c, "re-authentication failed").map(|_| "");
    }
    let mut sta = None;
    if !sta_s.is_empty() {
        let mut m = [0u8; 6];
        let mut it = sta_s.trim().split(|ch| ch == ':' || ch == '-');
        for b in m.iter_mut() {
            *b = it.next().and_then(|h| u8::from_str_radix(h, 16).ok()).ok_or("bad sta")?;
        }
        sta = Some(m);
    }
    arch_aarch64::_print(format_args!(" [OWNER] BENCH wifi-inject {} requested ({})\n", kind, reason.trim()));
    // HookProbe Neuro (bench, with `neuro`): fault el0-neuro through its real supervised call path
    #[cfg(feature = "neuro")]
    if kind == "neuro-fault" {
        return crate::neuro::bench_fault();
    }
    // `neuro-slots-N[-BASE]`: N synthetic devices (MAC range from BASE) through the Neuro host (slot pressure)
    #[cfg(feature = "neuro")]
    if let Some(rest) = kind.strip_prefix("neuro-slots-") {
        let mut it = rest.split('-');
        let n = it.next().and_then(|v| v.parse::<u16>().ok()).filter(|n| (1..=128).contains(n)).ok_or("neuro-slots-N[-BASE]: 1 <= N <= 128")?;
        let base = it.next().map_or(Some(0), |v| v.parse::<u16>().ok()).ok_or("neuro-slots-N[-BASE]: BASE is a number")?;
        return crate::neuro::bench_slots(n, base);
    }
    // Pre-soak item 2 (bench only): `evlog-burst-N` pushes N synthetic detections into the event ring in one go
    // (rule 199, sources 192.0.2.x TEST-NET-1) so the evidence log's paced full-batch write + `dropped` accounting
    // is exercised on the real eMMC path. N <= 60 (the event ring holds 64).
    #[cfg(feature = "appersist")]
    if let Some(n) = kind.strip_prefix("evlog-burst-").and_then(|v| v.parse::<u32>().ok()) {
        if n == 0 || n > 60 {
            return Err("evlog-burst-N: 1 <= N <= 60");
        }
        for i in 0..n {
            crate::events::push_hit(199, crate::rules::SEV_LOW as u8, crate::packet::PASS as u8, crate::verdict::CLASS_OBSERVE, 0xC000_0200 | (1 + i % 254));
        }
        arch_aarch64::_print(format_args!(" [BENCH] evlog-burst: {} synthetic detections pushed (rule 199)\n", n));
        return Ok("evlog-burst pushed");
    }
    crate::el0srv::keyer::inject(kind, sta)
}

/// Boot-time half of the factory reset: zero the journal region (called last, after the other stores).
pub fn wipe_journal() -> Result<u64, &'static str> {
    unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) if PERSISTENT => j.wipe(&mut **d).map_err(|_| "journal write failed"),
            _ => Err("no persistent journal"),
        }
    }
}

/// Owner alert webhook (operator 2026-11-10): `POST /api/alert-hook` — `op=set` with ip, port, format
/// (ntfy|gotify|json), path (the topic / endpoint), secret (the signing secret, >= 16 chars; only its hash is kept),
/// min_severity (critical|high|medium|low), or `op=remove`. Same guards + re-auth as every owner write.
pub fn alert_hook(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<u64, &'static str> {
    use crate::alerthook::{Hook, FMT_GOTIFY, FMT_JSON, FMT_NTFY, PATH_MAX};
    let mut b = [[0u8; 192]; 10];
    let [ref mut b0, ref mut b2, ref mut b3, ref mut b4, ref mut b5, ref mut b6, ref mut b7, ref mut b8, ref mut b9, ref mut b10] = b;
    let op = form_get(body, "op", b0).unwrap_or("");
    let reason = form_get(body, "reason", b2).unwrap_or("");
    let permanent = form_get(body, "permanent", b3) == Some("true");
    let seq: u64 = form_get(body, "seq", b4).and_then(|v| v.parse().ok()).unwrap_or(0);
    let ip_s = form_get(body, "ip", b5).unwrap_or("");
    let port: u16 = form_get(body, "port", b6).and_then(|v| v.parse().ok()).unwrap_or(0);
    let fmt_s = form_get(body, "format", b7).unwrap_or("ntfy");
    let path = form_get(body, "path", b8).unwrap_or("");
    let secret = form_get(body, "secret", b9).unwrap_or("");
    let sev_s = form_get(body, "min_severity", b10).unwrap_or("high");
    let tag = crate::mcauth::session_tag(c.session);
    if !origin_ok(c.origin, c.host) {
        return Err("origin");
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return Err("csrf");
    }
    if !crate::actions::rate_ok(tag, c.now_ms) {
        return Err("rate limited: at most 20 writes a minute per session");
    }
    if !crate::actions::accept_seq(tag, seq) {
        return Err("replay");
    }
    if reason.trim().len() < 3 {
        return Err("reason required");
    }
    if !permanent {
        return Err("permanent=true required");
    }
    let r = match op {
        "remove" => oj::rec(Kind::AlertHook, oj::OP_REMOVE, b"-", 0, b"/"),
        "set" => {
            let mut ip = [0u8; 4];
            let mut parts = ip_s.split('.');
            for o in ip.iter_mut() {
                *o = parts.next().and_then(|p| p.parse().ok()).ok_or("ip: a.b.c.d")?;
            }
            if parts.next().is_some() {
                return Err("ip: a.b.c.d");
            }
            let fmt = match fmt_s { "ntfy" => FMT_NTFY, "gotify" => FMT_GOTIFY, "json" => FMT_JSON, _ => return Err("format: ntfy|gotify|json") };
            let min_sev = match sev_s { "critical" => 1, "high" => 2, "medium" => 3, "low" => 4, _ => return Err("min_severity: critical|high|medium|low") };
            if secret.trim().len() < 16 {
                return Err("secret: at least 16 characters (the receiver verifies X-HQ-Signature with it)");
            }
            if path.len() > PATH_MAX {
                return Err("path too long");
            }
            let h = Hook { ip, port, fmt, min_sev, key: boot_abi::sha256::digest(secret.trim().as_bytes()), path: [0; PATH_MAX], plen: 0 };
            let enc = h.encode();
            Hook::decode(&enc, path.as_bytes()).ok_or("target: ip + port (not 0) and a path starting with /")?;
            oj::rec(Kind::AlertHook, oj::OP_SET, &enc, 0, path.as_bytes())
        }
        _ => return Err("op: set|remove"),
    };
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return Err("re-authentication failed");
    }
    if !installed() {
        install_ram(&[0u8; 32]); // an image without persistence, a cloud machine today: it lasts until reboot, as an owner rule does
    }
    let mut r = r;
    r.session = u32::from_le_bytes(tag);
    r.ms = c.now_ms;
    let res = unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => j.append(&mut **d, r),
            _ => return Err("no journal"),
        }
    };
    match res {
        Ok(seq) => Ok(seq),
        Err(oj::JErr::Full) => Err("journal full"),
        Err(oj::JErr::RolledBack) => Err("rolled back: this journal is older than its anchored state — a factory reset is required before new owner changes"),
        Err(_) => Err("storage error"),
    }
}

/// The journal on the card was read to its end in this start (known in a locked one only).
fn journal_whole() -> bool {
    unsafe { WHOLE && PERSISTENT && !LAST_REPLAY.damaged && !LAST_REPLAY.rollback }
}

/// G28 at boot: the owner that Mission Control uses — a journal rotation when it names THIS OWNER.TXT, else the
/// file's owner (an OWNER.TXT re-flashed since the rotation is the physical-access recovery and wins).
pub fn effective_owner(file_owner: Option<crate::mcauth::Owner>) -> (Option<crate::mcauth::Owner>, &'static str) {
    // a locked start needs a journal that reads to its end
    if crate::anchor::start::locked().is_some() && !journal_whole() {
        return (None, "NOBODY: this start is locked and the journal cannot say which owner key counts. Restart first; if it stays so, install the image again over USB");
    }
    match oj::owner_rotation() {
        Some(r) if r.target[48..64] == crate::ownerjournal::owner_file_hash()[..16] => {
            let t = r.target;
            // Journal record layout: salt[0..16] ‖ verifier[16..48] ‖ OWNER.TXT hash prefix[48..64].
            let (Ok(salt), Ok(verifier)) = (<[u8; 16]>::try_from(&t[..16]), <[u8; 32]>::try_from(&t[16..48])) else {
                return (file_owner, "OWNER.TXT");
            };
            if r.kind == Kind::OwnerKey2 as u8 {
                let iterations = u32::from_le_bytes([r.reason[0], r.reason[1], r.reason[2], r.reason[3]]);
                if r.value != 2 || r.rlen < 4 || !(hal::stretch::ITER_MIN..=hal::stretch::ITER_MAX).contains(&iterations) {
                    // never the file's owner here: that would bring a replaced key back
                    return (None, "UNREADABLE owner key record: flash a new OWNER.TXT");
                }
                return (Some(crate::mcauth::Owner { salt, verifier, iterations, bound: true }), "owner key from the journal (stretched) — OWNER.TXT superseded");
            }
            (Some(crate::mcauth::Owner::plain(salt, verifier)), "rotated by the owner (journal) — OWNER.TXT superseded")
        }
        Some(_) => (file_owner, "OWNER.TXT changed since the owner's rotation (re-flash recovery) — the rotation is ignored"),
        None => (file_owner, "OWNER.TXT"),
    }
}

/// `[P-owner-rotate]` (G28)
pub fn rotate_selftest() -> bool {
    use crate::mcauth::{session_hex, verifier_for, Auth, Owner};
    let (old, new) = (b"old-owner-key-for-rotation-test" as &[u8], "new-owner-key-for-rotation-0001");
    let Ok(salt) = <[u8; 16]>::try_from(&boot_abi::sha256::digest(old)[..16]) else { return false };
    // The new owner's salt: in production rand16() (TRNG, fail-closed); here a derived test value.
    let Ok(test_salt) = <[u8; 16]>::try_from(&boot_abi::sha256::digest(b"P-owner-rotate test salt")[..16]) else { return false };
    let file_owner = Owner::plain(salt, verifier_for(&salt, old));
    crate::ownerjournal::set_owner_file_hash([0x11; 32]);
    let secret = crate::mcauth::swap_device_secret(None); // first a device without a secret of its own: the plain form
    let mut auth = Auth::new(Some(file_owner));
    let id = match auth.login(old, 7_000, || Some([0x31; 16])) { Ok(i) => i, Err(_) => return false };
    let mut hex = [0u8; 32];
    session_hex(&id, &mut hex);
    let sess = core::str::from_utf8(&hex).unwrap_or("");
    let mut tok = [0u8; 32];
    let _ = crate::mcauth::csrf_token(Some(sess), &mut tok);
    let csrf = core::str::from_utf8(&tok).unwrap_or("");
    let c = Ctx { session: Some(sess), origin: "https://10.99.0.1", host: "10.99.0.1", csrf, now_ms: 7_000 };
    install_ram(&[0x42u8; 32]);
    oj::clear();
    let base = crate::actions::last_seq(crate::mcauth::session_tag(Some(sess))) + 1;
    let mut buf = [0u8; 300];
    // a journal in memory only: refused, and nothing is used up. From here on this one counts as lasting
    let kept_only = b"owner_key=old-owner-key-for-rotation-test&new_owner_key=new-owner-key-for-rotation-0001&reason=rotate&permanent=true&seq=1";
    let lasts = rotate_owner_key(&c, kept_only, &mut auth, Some(test_salt)) == Err(NOT_KEPT) && oj::owner_rotation().is_none() && auth.check(Some(sess), 7_010);
    unsafe { PERSISTENT = true };
    fn form(buf: &mut [u8; 300], s: &str, q: u64) -> usize {
        let mut n = s.len();
        buf[..n].copy_from_slice(s.as_bytes());
        buf[n..n + 5].copy_from_slice(b"&seq=");
        n += 5;
        let mut d = [0u8; 20];
        let (mut k, mut v) = (20, q);
        loop {
            k -= 1;
            d[k] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        buf[n..n + 20 - k].copy_from_slice(&d[k..]);
        n + 20 - k
    }
    let n = form(&mut buf, "owner_key=wrong-key-xxxxxxxxxxxxx&new_owner_key=new-owner-key-for-rotation-0001&reason=rotate&permanent=true", base);
    let bad_reauth = rotate_owner_key(&c, &buf[..n], &mut auth, Some(test_salt)) == Err("re-authentication failed");
    let n = form(&mut buf, "owner_key=old-owner-key-for-rotation-test&new_owner_key=short&reason=rotate&permanent=true", base + 1);
    let weak = rotate_owner_key(&c, &buf[..n], &mut auth, Some(test_salt)).is_err();
    let n = form(&mut buf, "owner_key=old-owner-key-for-rotation-test&new_owner_key=new-owner-key-for-rotation-0001&reason=rotate&permanent=true", base + 2);
    let rotated = rotate_owner_key(&c, &buf[..n], &mut auth, Some(test_salt)).is_ok();
    let sessions_ended = !auth.check(Some(sess), 7_100);
    let old_refused = auth.login(old, 7_200, || Some([0x32; 16])).is_err();
    let new_ok = auth.login(new.as_bytes(), 7_300, || Some([0x33; 16])).is_ok();
    // revoke-all keeps the rotation; boot precedence: same OWNER.TXT -> rotated, a re-flashed one -> the file
    let kept = oj::owner_rotation().is_some();
    let (eff, _) = effective_owner(Some(file_owner));
    let boot_rotated = eff.is_some_and(|o| o.verifier == verifier_for(&test_salt, new.as_bytes()));
    crate::ownerjournal::set_owner_file_hash([0x22; 32]);
    let (eff2, _) = effective_owner(Some(file_owner));
    // a locked start without a readable journal: nobody signs in, the replaced key least of all
    #[cfg(not(feature = "cm5"))]
    let nobody = {
        use crate::anchor::start::{test_kept, Kept};
        let was = (test_kept(Kept::Locked("test")), unsafe { PERSISTENT });
        unsafe { PERSISTENT = false };
        let none = effective_owner(Some(file_owner)).0.is_none();
        // persistent, but not read strictly to its end: nobody either
        unsafe { (PERSISTENT, WHOLE) = (true, false) };
        let unread = effective_owner(Some(file_owner)).0.is_none();
        unsafe { WHOLE = true };
        let some = unsafe { LAST_REPLAY.damaged || LAST_REPLAY.rollback } || effective_owner(Some(file_owner)).0.is_some();
        test_kept(was.0);
        unsafe { (PERSISTENT, WHOLE) = (was.1, false) };
        none && unread && some
    };
    #[cfg(feature = "cm5")]
    let nobody = true;
    let reflash_wins = eff2 == Some(file_owner);
    // alert hook set with the NEW key, then churn the journal until it compacts: both settings must survive
    // compaction and a replay (each carried record keeps its own sequence number)
    let sess2 = auth.login(new.as_bytes(), 8_000, || Some([0x34; 16])).ok();
    let hook_ok = sess2.is_some_and(|id| {
        let mut hx = [0u8; 32];
        session_hex(&id, &mut hx);
        let s2 = core::str::from_utf8(&hx).unwrap_or("");
        let mut t2 = [0u8; 32];
        let _ = crate::mcauth::csrf_token(Some(s2), &mut t2);
        let c2 = Ctx { session: Some(s2), origin: "https://10.99.0.1", host: "10.99.0.1", csrf: core::str::from_utf8(&t2).unwrap_or(""), now_ms: 8_000 };
        let q = crate::actions::last_seq(crate::mcauth::session_tag(Some(s2))) + 1;
        let n = form(&mut buf, "op=set&ip=10.99.0.20&port=8080&format=ntfy&path=/heqk&secret=sixteen-chars-secret&min_severity=high&reason=alerts&permanent=true&owner_key=new-owner-key-for-rotation-0001", q);
        alert_hook(&c2, &buf[..n], &mut auth).is_ok()
    });
    let hook_set = crate::alerthook::get().is_some_and(|h| h.port == 8080 && h.path() == "/heqk");
    let mut churn = true;
    for k in 0..90u32 {
        let mut r = oj::rec(Kind::ShieldBlock, if k % 2 == 0 { oj::OP_SET } else { oj::OP_REMOVE }, b"churn.example", 1, b"churn");
        r.ms = 9_000 + k as u64;
        churn &= unsafe {
            match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
                (Some(j), Some(d)) => j.append(&mut **d, r).is_ok(),
                _ => false,
            }
        };
    }
    let compacted = unsafe { (*core::ptr::addr_of!(J)).as_ref().is_some_and(|j| j.epoch() > 1) };
    let replay_clean = unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => !j.replay(&**d).damaged,
            _ => false,
        }
    };
    let carried = oj::owner_rotation().is_some() && crate::alerthook::get().is_some_and(|h| h.port == 8080);
    let survive = hook_ok && hook_set && churn && compacted && replay_clean && carried;
    // a key with spaces and signs, as a browser sends it: chosen on one form, it signs in on the other
    let sess3 = auth.login(new.as_bytes(), 10_000, || Some([0x35; 16])).ok();
    let signs = sess3.is_some_and(|id| {
        let (mut hx, mut t3) = ([0u8; 32], [0u8; 32]);
        session_hex(&id, &mut hx);
        let s3 = core::str::from_utf8(&hx).unwrap_or("");
        let _ = crate::mcauth::csrf_token(Some(s3), &mut t3);
        let c3 = Ctx { session: Some(s3), origin: "https://10.99.0.1", host: "10.99.0.1", csrf: core::str::from_utf8(&t3).unwrap_or(""), now_ms: 10_000 };
        let q = crate::actions::last_seq(crate::mcauth::session_tag(Some(s3))) + 1;
        let n = form(&mut buf, "owner_key=new-owner-key-for-rotation-0001&new_owner_key=my+dog+%26+cat+100%25+%2B+1&reason=rotate&permanent=true", q);
        rotate_owner_key(&c3, &buf[..n], &mut auth, Some(test_salt)).is_ok()
            && crate::http::with_login_key(b"token=my+dog+%26+cat+100%25+%2B+1", |k| auth.login(k, 10_100, || Some([0x36; 16]))).is_ok()
            && { // the next request stays, everything that was received before it is gone
                let (mut used, mut b) = (6, *b"secret--");
                crate::http::tidy(&mut used, &mut b, 2);
                crate::http::tidy(&mut used, &mut b, 2);
                b == *b"se\0\0\0\0--" && used == 2
            }
            && auth.login(b"my dog & cat 100% + 1", 10_200, || Some([0x37; 16])).is_ok()
    });
    // a device with a secret: the new key is stretched first, and only then is anything changed
    oj::clear();
    crate::ownerjournal::set_owner_file_hash([0x11; 32]);
    let _ = crate::mcauth::swap_device_secret(Some([0x6b; 32]));
    let mut a2 = Auth::new(Some(file_owner));
    let mut ids = [[0u8; 32]; 2];
    for (k, h) in ids.iter_mut().enumerate() {
        session_hex(&a2.login(old, 20_000, || Some([0x41 + k as u8; 16])).unwrap_or([0; 16]), h);
    }
    let mut toks = [[0u8; 32]; 2];
    let [s1, s2] = [core::str::from_utf8(&ids[0]).unwrap_or(""), core::str::from_utf8(&ids[1]).unwrap_or("")];
    let _ = crate::mcauth::csrf_token(Some(s1), &mut toks[0]);
    let _ = crate::mcauth::csrf_token(Some(s2), &mut toks[1]);
    let ctx = |s, t, now_ms| Ctx { session: Some(s), origin: "https://10.99.0.1", host: "10.99.0.1", csrf: core::str::from_utf8(t).unwrap_or(""), now_ms };
    let (c1, c2) = (ctx(s1, &toks[0], 20_000), ctx(s2, &toks[1], 20_000));
    let q = |s| crate::actions::last_seq(crate::mcauth::session_tag(Some(s))) + 1;
    const ASK: &str = "owner_key=old-owner-key-for-rotation-test&new_owner_key=new-owner-key-for-rotation-0001&reason=my+reason&permanent=true";
    // a wrong current key: answered at once, no work
    let n = form(&mut buf, "owner_key=wrong-key-xxxxxxxxxxxxx&new_owner_key=new-owner-key-for-rotation-0001&reason=rotate&permanent=true", q(s1));
    let wrong = rotate_ready(4, &c1, &buf[..n], &mut a2, Some(test_salt)) && a2.finish(20_000) == 0 && rotate_owner_key(&c1, &buf[..n], &mut a2, None) == Err("re-authentication failed");
    // the connection goes while the work runs: nothing is changed
    let n = form(&mut buf, ASK, q(s1));
    let gone = !rotate_ready(4, &c1, &buf[..n], &mut a2, Some(test_salt)) && a2.busy_for(4, 20_010) && {
        a2.leave(4);
        a2.finish(20_010) == 0 && !a2.stretched() && oj::owner_rotation().is_none() && a2.check(Some(s1), 20_010)
    };
    // the whole way; a second change at the same time is refused, and the first is not disturbed
    let n = form(&mut buf, ASK, q(s1));
    let begun = !rotate_ready(5, &c1, &buf[..n], &mut a2, Some(test_salt)) && a2.busy_for(5, 20_020) && oj::owner_rotation().is_none();
    let mut buf2 = [0u8; 300];
    let m = form(&mut buf2, ASK, q(s2));
    let second = rotate_ready(6, &c2, &buf2[..m], &mut a2, Some(test_salt)) && rotate_owner_key(&c2, &buf2[..m], &mut a2, None) == Err("another change of the owner key is running: try again");
    let slices = a2.finish(20_020);
    let stored = begun && second && slices > 1 && !a2.busy_for(5, 20_030) && rotate_ready(5, &c1, &buf[..n], &mut a2, None) && rotate_owner_key(&c1, &buf[..n], &mut a2, None).is_ok()
        && a2.stretched() && !a2.check(Some(s1), 20_040) && !a2.check(Some(s2), 20_040);
    let rec2 = oj::owner_rotation().is_some_and(|r| r.kind == Kind::OwnerKey2 as u8 && r.value == 2 && r.reason[..4] == hal::stretch::ITER_NEW.to_le_bytes() && &r.reason[4..r.rlen as usize] == b"my reason" && r.target[16..48] != verifier_for(&test_salt, new.as_bytes()));
    // the next boot takes it, and only the new key signs in; on another device it is worth nothing
    let sign = |secret: [u8; 32], key: &[u8]| {
        let _ = crate::mcauth::swap_device_secret(Some(secret));
        let mut b = Auth::new(effective_owner(Some(file_owner)).0);
        let _ = b.before_login(1, [10, 99, 0, 9], key, 30_000, || Some([0x51; 16]));
        b.finish(30_000);
        b.login_from([10, 99, 0, 9], key, 30_001, || Some([0x52; 16])).is_ok()
    };
    let boots = sign([0x6b; 32], new.as_bytes()) && !sign([0x6b; 32], old) && !sign([0x6c; 32], new.as_bytes());
    let _ = crate::mcauth::swap_device_secret(secret);
    let bound = wrong && gone && stored && rec2 && boots;
    oj::clear();
    unsafe { PERSISTENT = false };
    let pass = lasts && nobody && bad_reauth && weak && rotated && sessions_ended && old_refused && new_ok && kept && boot_rotated && reflash_wins && survive && signs && bound;
    arch_aarch64::_print(format_args!(
        " [P-owner-rotate] {} — G28 owner-key rotation: refused without storage that lasts={} wrong current key refused={} weak new key refused={} rotated={} every session ended={} old key refused={} new key signs in={} kept in the journal={} next boot uses it={} a re-flashed OWNER.TXT wins={} | alert hook set + both settings survive compaction and replay={} a key with spaces and signs signs in={} | on a device with a secret: a wrong current key costs no work={}, the connection goes: nothing changed={}, stretched ({} slices) then stored, a second change refused={}, the record={}, the next boot takes only the new key and another device none={}\n",
        if pass { "PASS" } else { "FAIL" }, lasts, bad_reauth, weak, rotated, sessions_ended, old_refused, new_ok, kept, boot_rotated, reflash_wins, survive, signs, wrong, gone, slices, stored, rec2, boots));
    pass
}

/// `[P-ownerapi]`
pub fn selftest() -> bool {
    use crate::mcauth::{session_hex, verifier_for, Auth, Owner};
    let token: &[u8] = b"owner-key-for-the-journal-test";
    let salt = [7u8; 16];
    let mut auth = Auth::new(Some(Owner::plain(salt, verifier_for(&salt, token))));
    let id = match auth.login(token, 5_000, || Some([0x24; 16])) { Ok(i) => i, Err(_) => return false };
    let mut hex = [0u8; 32];
    session_hex(&id, &mut hex);
    let sess = core::str::from_utf8(&hex).unwrap_or("");
    let mut tok = [0u8; 32];
    let _ = crate::mcauth::csrf_token(Some(sess), &mut tok);
    let csrf = core::str::from_utf8(&tok).unwrap_or("");
    let good = Ctx { session: Some(sess), origin: "https://10.99.0.1", host: "10.99.0.1", csrf, now_ms: 5_000 };
    install_ram(&[0x24u8; 32]);
    oj::clear();
    let k = "&owner_key=owner-key-for-the-journal-test";
    let mut buf = [0u8; 400];
    fn fill(buf: &mut [u8; 400], s: &[&str]) -> usize {
        let mut n = 0;
        for p in s {
            buf[n..n + p.len()].copy_from_slice(p.as_bytes());
            n += p.len();
        }
        n
    }
    let n = fill(&mut buf, &["op=set&kind=shield_allow&target=School.Example&reason=wrongly+blocked&permanent=true", k, "&seq=1"]);
    let set = submit(&good, &buf[..n], &mut auth).is_ok_and(|o| o.seq == 1) && oj::shield_allowed(b"school.example");
    let n = fill(&mut buf, &["op=set&kind=shield_block&target=games.example&reason=homework", k, "&seq=2"]);
    let unconfirmed = submit(&good, &buf[..n], &mut auth) == Err("permanent=true required (or use a temporary action)") && !oj::shield_blocked(b"games.example");
    let n = fill(&mut buf, &["op=set&kind=shield_block&target=games.example&reason=homework&permanent=true&owner_key=wrong&seq=3"]);
    let reauth = submit(&good, &buf[..n], &mut auth) == Err("re-authentication failed");
    let n = fill(&mut buf, &["op=set&kind=device_policy&target=02:00:00:00:00:51&value=quarantine&reason=preview&dry_run=1&seq=4"]);
    let dry = submit(&good, &buf[..n], &mut auth).is_ok_and(|o| o.seq == 0 && o.before == "full" && o.after == "quarantine") && oj::device_policy(&[2, 0, 0, 0, 0, 0x51]).is_none();
    let n = fill(&mut buf, &["op=set&kind=device_policy&target=ff:ff:ff:ff:ff:ff&value=full&reason=xyz&permanent=true", k, "&seq=5"]);
    let bad_mac = submit(&good, &buf[..n], &mut auth) == Err("target");
    let n = fill(&mut buf, &["op=set&kind=shield_allow&target=a.example&reason=xyz&permanent=true", k, "&seq=5"]);
    let replay = submit(&good, &buf[..n], &mut auth) == Err("replay");
    let bad_origin = submit(&Ctx { origin: "https://evil.example", ..Ctx { ..good } }, b"op=set&kind=shield_allow&target=a.example&reason=xyz&permanent=true&seq=9", &mut auth) == Err("origin");
    // ADR 0055 D7/D8: revoke ALL owner rules — re-auth required, then nothing the owner set remains
    let n = fill(&mut buf, &["op=set&kind=shield_block&target=games.example&reason=homework&permanent=true", k, "&seq=10"]);
    let two = submit(&good, &buf[..n], &mut auth).is_ok() && oj::shield_blocked(b"games.example") && oj::shield_allowed(b"school.example");
    let n = fill(&mut buf, &["op=revoke_all&reason=start+over&permanent=true&owner_key=wrong&seq=11"]);
    let ra_reauth = submit(&good, &buf[..n], &mut auth) == Err("re-authentication failed") && oj::shield_blocked(b"games.example");
    let n = fill(&mut buf, &["op=revoke_all&reason=start+over&permanent=true", k, "&seq=12"]);
    let revoked = submit(&good, &buf[..n], &mut auth).is_ok_and(|o| o.seq > 0) && !oj::shield_blocked(b"games.example") && !oj::shield_allowed(b"school.example");
    let revoke_all = two && ra_reauth && revoked;
    // A-01 owner exceptions (kind=lan_access): preview, temporary (RAM, in force now), always (journaled), guardrails, remove
    let la0 = *crate::lanaccess::table();
    let m51 = [2u8, 0, 0, 0, 0, 0x51];
    let printer = hal::policy::Addr::v4([192, 168, 1, 50]);
    let n = fill(&mut buf, &["op=set&kind=lan_access&target=02:00:00:00:00:51&value=192.168.1.50:631&reason=printing&expires=3600&dry_run=1&seq=13"]);
    let la_dry = submit(&good, &buf[..n], &mut auth).is_ok_and(|o| o.seq == 0 && o.before == "blocked") && !crate::lanaccess::table().allows(&m51, &printer, 631, 1);
    let n = fill(&mut buf, &["op=set&kind=lan_access&target=02:00:00:00:00:51&value=192.168.1.50:631&reason=printing&expires=3600", k, "&seq=14"]);
    let la_tmp = submit(&good, &buf[..n], &mut auth).is_ok_and(|o| o.seq > 0 && o.after == "allowed (temporary)")
        && crate::lanaccess::table().allows(&m51, &printer, 631, crate::lanaccess::now_ms())
        && !crate::lanaccess::table().allows(&m51, &printer, 22, crate::lanaccess::now_ms());
    let n = fill(&mut buf, &["op=set&kind=lan_access&target=any&value=192.168.1.20&reason=nas&permanent=true", k, "&seq=15"]);
    let la_always = submit(&good, &buf[..n], &mut auth).is_ok_and(|o| o.after == "allowed (always)")
        && crate::lanaccess::table().allows(&[2, 0, 0, 0, 0, 9], &hal::policy::Addr::v4([192, 168, 1, 20]), 445, u64::MAX - 1);
    let n = fill(&mut buf, &["op=set&kind=lan_access&target=any&value=8.8.8.8&reason=nope&permanent=true", k, "&seq=16"]);
    let la_public = submit(&good, &buf[..n], &mut auth).is_err();
    let n = fill(&mut buf, &["op=set&kind=lan_access&target=any&value=10.0.0.0/8&reason=too+broad&permanent=true", k, "&seq=17"]);
    let la_broad = submit(&good, &buf[..n], &mut auth).is_err();
    let n = fill(&mut buf, &["op=set&kind=lan_access&target=02:00:00:00:00:51&value=192.168.1.50:631&reason=printing", k, "&seq=18"]);
    let la_unconfirmed = submit(&good, &buf[..n], &mut auth).is_err();
    let n = fill(&mut buf, &["op=remove&kind=lan_access&target=02:00:00:00:00:51&value=192.168.1.50:631&reason=done", k, "&seq=19"]);
    let la_remove = submit(&good, &buf[..n], &mut auth).is_ok() && !crate::lanaccess::table().allows(&m51, &printer, 631, crate::lanaccess::now_ms());
    // a name Shield decides before the rules: the preview says that nothing changes
    let mut same = true;
    let good = Ctx { now_ms: good.now_ms + 61_000, ..good }; // a session may write 20 times a minute, and the rows above did
    for (kind, name, seq) in [("shield_allow", "dns.google", "20"), ("shield_block", "dns.google", "21"), ("shield_allow", "use-application-dns.net", "22"), ("shield_block", "mask.icloud.com", "23")] {
        let n = fill(&mut buf, &["op=set&kind=", kind, "&target=", name, "&reason=preview&dry_run=1&seq=", seq]);
        same &= submit(&good, &buf[..n], &mut auth).is_ok_and(|o| o.seq == 0 && o.after == o.before && o.shadowed_by.starts_with("Shield decides"));
    }
    let n = fill(&mut buf, &["op=set&kind=shield_block&target=games.example&reason=preview&dry_run=1&seq=24"]);
    let o = submit(&good, &buf[..n], &mut auth);
    same &= o.is_ok_and(|o| o.after == "blocked" && o.shadowed_by.is_empty());
    // the list of rules says the same as the preview: of these two only the second one takes effect
    for (name, seq) in [("dns.google", "25"), ("games.example", "26")] {
        let n = fill(&mut buf, &["op=set&kind=shield_block&target=", name, "&reason=list&permanent=true", k, "&seq=", seq]);
        same &= submit(&good, &buf[..n], &mut auth).is_ok();
    }
    {
        let mut jb = alloc::vec![0u8; 4096];
        let mut w = crate::mcstate::JsonBuf::new(&mut jb);
        render(&mut w);
        let n = w.len;
        let t = core::str::from_utf8(&jb[..n]).unwrap_or("");
        same &= t.contains("\"target\":\"dns.google\",\"value\":\"block\",\"effective\":false,\"shadowed_by\":\"Shield decides")
            && t.contains("\"target\":\"games.example\",\"value\":\"block\",\"effective\":true,\"shadowed_by\":null}");
    }
    // a dry run says who asks: the device with a lease, or an address nobody has
    let me = arch_aarch64::dhcpd::Lease { used: true, mac: m51, ip: [10, 99, 0, 51], expires: 100, ..arch_aarch64::dhcpd::LEASE0 };
    let says = |peer: [u8; 4], o: Outcome, want: &str| {
        let mut jb = [0u8; 400];
        let mut w = crate::mcstate::JsonBuf::new(&mut jb);
        render_outcome(&o, &Asker { peer, leases: core::slice::from_ref(&me), lease_now: 1 }, &mut w);
        let n = w.len;
        core::str::from_utf8(&jb[..n]).is_ok_and(|s| s.contains("\"asker\":") == !want.is_empty() && s.contains(want) && s.ends_with('}'))
    };
    let asks = o.is_ok_and(|o| says([10, 99, 0, 51], o, "\"asker\":{\"path\":\"device\",\"mac\":\"02:00:00:00:00:51\"}")
        && says([10, 99, 0, 52], o, "\"path\":\"unknown\"") && says([10, 99, 0, 51], Outcome { seq: 7, ..o }, ""));
    let lan_access = la_dry && la_tmp && la_always && la_public && la_broad && la_unconfirmed && la_remove;
    *crate::lanaccess::table() = la0;
    oj::clear();
    let pass = set && unconfirmed && reauth && dry && bad_mac && replay && bad_origin && revoke_all && lan_access && same && asks;
    arch_aarch64::_print(format_args!(
        " [P-ownerapi] {} — ADR 0055 owner-rules API: permanent set (re-auth + permanent=true) lands in the journal={} unconfirmed set refused={} wrong owner key refused={} dry run previews without writing={} broadcast MAC refused={} replayed seq refused={} foreign Origin refused={} revoke-all (re-auth, then no owner rule left)={} A-01 lan_access (preview / temporary in force / always / public refused / too broad refused / needs expires or permanent / remove)={}/{}/{}/{}/{}/{}/{} a name Shield decides first is previewed unchanged={} a dry run says who asks={}\n",
        if pass { "PASS" } else { "FAIL" }, set, unconfirmed, reauth, dry, bad_mac, replay, bad_origin, revoke_all,
        la_dry, la_tmp, la_always, la_public, la_broad, la_unconfirmed, la_remove, same, asks
    ));
    pass
}

/// `[P-newdev]` — finding D-01: the owner setting for new devices through the API (`new_devices`, `submit`) and the
/// journal. The forwarding side is `[P-newdev-fwd]`.
pub fn newdev_selftest() -> bool {
    use crate::devpolicy::{self as dp, Basis, Dest};
    use crate::mcauth::{session_hex, verifier_for, Auth, Owner};
    use arch_aarch64::dhcpd::{Lease, LEASE0};
    let token: &[u8] = b"owner-key-for-the-newdev-test";
    let salt = [9u8; 16];
    let mut auth = Auth::new(Some(Owner::plain(salt, verifier_for(&salt, token))));
    let id = match auth.login(token, 5_000, || Some([0x2d; 16])) { Ok(i) => i, Err(_) => return false };
    let mut hex = [0u8; 32];
    session_hex(&id, &mut hex);
    let sess = core::str::from_utf8(&hex).unwrap_or("");
    let mut tok = [0u8; 32];
    let _ = crate::mcauth::csrf_token(Some(sess), &mut tok);
    let csrf = core::str::from_utf8(&tok).unwrap_or("");
    install_ram(&[0x2du8; 32]);
    oj::clear();
    dp::load_text(b"");
    dp::reset_new();
    crate::actions::reset();
    // the household: A asks (10.99.0.21), B and C hold leases, D was seen earlier (its lease ran out)
    let m = |b: u8| [0x02u8, 0, 0, 0, 0, b];
    let (ma, mb, mc, md) = (m(0xa1), m(0xa2), m(0xa3), m(0xa4));
    let lease = |mac: [u8; 6], ip: u8, expires: u64| Lease { used: true, mac, ip: [10, 99, 0, ip], expires, ..LEASE0 };
    let leases = [lease(ma, 21, 2_000), lease(mb, 22, 2_000), lease(mc, 23, 2_000), lease(md, 24, 500)];
    let from = |peer: [u8; 4]| Asker { peer, leases: &leases, lease_now: 1_000 };
    let a = from([10, 99, 0, 21]);
    let k = "&owner_key=owner-key-for-the-newdev-test";
    let mut q = crate::actions::last_seq(crate::mcauth::session_tag(Some(sess)));
    let mut now = 5_000u64;
    let mut buf = [0u8; 400];
    // one request: the next seq, 4 s later (the write rate limit is 20 a minute per session)
    let mut form = |parts: &[&str], buf: &mut [u8; 400]| -> (usize, u64) {
        use core::fmt::Write;
        q += 1;
        now += 4_000;
        let mut w = crate::mcstate::JsonBuf::new(&mut buf[..]);
        for p in parts {
            w.raw(p);
        }
        let _ = write!(w, "&seq={}", q);
        (w.len, now)
    };
    macro_rules! nd {
        ($asker:expr, $($p:expr),+) => {{
            let (n, t) = form(&[$($p),+], &mut buf);
            new_devices(&Ctx { session: Some(sess), origin: "https://10.99.0.1", host: "10.99.0.1", csrf, now_ms: t }, &buf[..n], &mut auth, $asker)
        }};
    }
    macro_rules! rule {
        ($($p:expr),+) => {{
            let (n, t) = form(&[$($p),+], &mut buf);
            submit(&Ctx { session: Some(sess), origin: "https://10.99.0.1", host: "10.99.0.1", csrf, now_ms: t }, &buf[..n], &mut auth)
        }};
    }
    let untouched = || oj::rule_count() == 0 && oj::new_devices().is_none() && dp::policy_of(&mb) == Pol::Full;
    const LOCKOUT: &str = "lockout: approve the device you are using, or use the management path (the asking device must be known by its lease)";
    // 1. the dry run previews and writes nothing; its answer lists the known devices
    let d = nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,02-00-00-00-00-a2&reason=new+devices+wait&dry_run=1");
    let mut jb = [0u8; 1400];
    let mut w = crate::mcstate::JsonBuf::new(&mut jb[..]);
    if let Ok(o) = &d {
        render_new_dev(o, b"approve=02:00:00:00:00:a1,02-00-00-00-00-a2", &a, &mut w);
    }
    let js = core::str::from_utf8(w.bytes()).unwrap_or("");
    let dry = d.is_ok_and(|o| o.dry && o.seq == 0 && o.before == Pol::Full && o.after == Pol::Quarantine && o.approvals == 2 && o.would_refuse.is_empty() && o.asker == AskerKind::Device(ma))
        && untouched() && !w.overflow && js.contains("\"would_refuse\":null") && js.ends_with("\"count\":4}")
        && js.contains("{\"mac\":\"02:00:00:00:00:a1\",\"ip\":\"10.99.0.21\",\"active\":true,\"private_mac\":true,\"policy\":\"full\",\"policy_basis\":\"default\",\"isolated\":false,\"state\":\"new\",\"approve\":true,\"asker\":true}")
        && js.contains("\"mac\":\"02:00:00:00:00:a4\",\"ip\":\"10.99.0.24\",\"active\":false") && js.contains("\"state\":\"new\",\"approve\":false,\"asker\":false}");
    // 2. no lockout: the asking device must be approved (or listed already), an asker that cannot be identified is
    //    refused, the management path is accepted
    let not_approved = nd!(&a, "value=quarantine&approve=02:00:00:00:00:a2&reason=new+devices+wait&permanent=true", k) == Err(LOCKOUT) && untouched();
    let no_lease = nd!(&from([10, 99, 0, 99]), "value=quarantine&approve=02:00:00:00:00:a1&reason=new+devices+wait&permanent=true", k) == Err(LOCKOUT)
        && nd!(&from([0; 4]), "value=internet_only&approve=02:00:00:00:00:a1&reason=new+devices+wait&permanent=true", k) == Err(LOCKOUT) && untouched();
    crate::actions::set_mgmt_net(u32::from_be_bytes([192, 0, 2, 1]), 24);
    let mgmt = nd!(&from([192, 0, 2, 7]), "value=quarantine&reason=new+devices+wait&dry_run=1").is_ok_and(|o| o.asker == AskerKind::Management && o.would_refuse.is_empty());
    crate::actions::set_mgmt_net(0, 0);
    let off_mgmt = nd!(&from([192, 0, 2, 7]), "value=quarantine&reason=new+devices+wait&dry_run=1").is_ok_and(|o| o.asker == AskerKind::Unknown && o.would_refuse == LOCKOUT);
    let lockout = not_approved && no_lease && mgmt && off_mgmt;
    // 3. never approved by this step: an isolated device, a quarantined one, one that is not known; a bad list
    let _ = crate::actions::add(crate::actions::Kind::Isolate, crate::actions::Target::Mac(mc), 600);
    const HELD: &str = "approve: an isolated or quarantined device is never approved by this step";
    let isolated = nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,02:00:00:00:00:a3&reason=new+devices+wait&permanent=true", k) == Err(HELD) && untouched();
    oj::test_rule(Kind::DevicePolicy, &mb, Some(Pol::Quarantine as u8));
    let quarantined = nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,02:00:00:00:00:a2&reason=new+devices+wait&permanent=true", k) == Err(HELD) && oj::new_devices().is_none();
    oj::test_rule(Kind::DevicePolicy, &mb, None);
    let unknown = nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,02:00:00:00:00:77&reason=new+devices+wait&permanent=true", k).is_err()
        && nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,zz&reason=new+devices+wait&permanent=true", k).is_err()
        && nd!(&a, "value=lan_only&approve=02:00:00:00:00:a1&reason=new+devices+wait&permanent=true", k).is_err() && untouched();
    let held = isolated && quarantined && unknown;
    // 4. the approvals and the setting must all fit, else nothing changes (this journal holds 64 records a half)
    let mut filled = true;
    for i in 0..60u8 {
        let t = [b'a' + i / 26, b'a' + i % 26, b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e'];
        filled &= nd_append(Kind::ShieldBlock, OP_SET, &t, 1, "fill", [0; 4], 0).is_ok();
    }
    let no_room = filled && oj::rule_count() == 60
        && nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,02:00:00:00:00:a2&reason=new+devices+wait&permanent=true", k)
            == Err("too many rules: the approvals and the setting do not all fit in the journal (nothing was changed)")
        && oj::rule_count() == 60 && oj::new_devices().is_none() && oj::device_policy(&ma).is_none();
    install_ram(&[0x2du8; 32]);
    oj::clear();
    // 5. turned on: confirmation and the owner key are needed; the approvals are written first, the setting last
    let unconfirmed = nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,02:00:00:00:00:a2&reason=new+devices+wait", k) == Err("permanent=true required")
        && nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,02:00:00:00:00:a2&reason=new+devices+wait&permanent=true&owner_key=wrong") == Err("re-authentication failed") && untouched();
    let on = nd!(&a, "value=quarantine&approve=02:00:00:00:00:a1,02:00:00:00:00:a2&reason=new+devices+wait&permanent=true", k);
    let (mut sa, mut sb, mut ss) = (0u64, 0u64, 0u64);
    oj::for_each(&mut |r: &oj::Rule| {
        let t = &r.target[..r.tlen as usize];
        match Kind::from_u8(r.kind) {
            Some(Kind::DevicePolicy) if t == ma => sa = r.seq,
            Some(Kind::DevicePolicy) if t == mb => sb = r.seq,
            Some(Kind::NewDevices) => ss = r.seq,
            _ => {}
        }
    });
    let turned_on = unconfirmed && on.is_ok_and(|o| o.seq == ss && o.approvals == 2 && !o.dry) && sa > 0 && sa < sb && sb < ss && oj::rule_count() == 3
        && dp::policy_basis(&ma) == (Pol::Full, Basis::OwnerRule) && dp::policy_basis(&mb) == (Pol::Full, Basis::OwnerRule)
        && dp::policy_basis(&md) == (Pol::Quarantine, Basis::NewDevice) && dp::policy_basis(&m(0x77)) == (Pol::Quarantine, Basis::NewDevice);
    // 6. one notice per new restricted device, bounded: 40 invented MACs fill neither the journal nor the table
    let t0 = dp::seen_now_ms();
    let refused = !dp::check(&md, Dest::Internet) && !dp::check(&md, Dest::DeviceMgmt) && dp::check(&md, Dest::Infra) && dp::check(&ma, Dest::DeviceMgmt);
    let mut seen = (0usize, false);
    dp::for_each_new(&mut |e: &dp::Seen| seen = (seen.0 + 1, e.mac == md && e.pol == Pol::Quarantine));
    let mut mbuf = [0u8; 64];
    let alert = dp::take_new_alert() == Some((md, Pol::Quarantine)) && dp::take_new_alert().is_none()
        && dp::new_alert_msg(&md, &mut mbuf) == "new device 02:00:00:00:00:a4 restricted until approved";
    for i in 0..40u8 {
        dp::note_new(&[0x02, 0x99, 0, 0, 0, i], Pol::Quarantine, t0 + 1_000);
    }
    let mut total = 0usize;
    dp::for_each_new(&mut |_e: &dp::Seen| total += 1);
    let mut gb = [0u8; 2200];
    let mut gw = crate::mcstate::JsonBuf::new(&mut gb[..]);
    render_new_devices(&mut gw);
    let gs = core::str::from_utf8(gw.bytes()).unwrap_or("");
    let notices = refused && seen == (1, true) && alert && (2..=9).contains(&total) && dp::new_more() && oj::rule_count() == 3
        && !gw.overflow && gs.starts_with("{\"setting\":\"quarantine\",\"journal_damaged\":false,\"journal_rollback\":false,\"devices_file_refused\":") && gs.contains(",\"waiting\":[{\"mac\":")
        && gs.contains("{\"mac\":\"02:00:00:00:00:a4\",\"policy\":\"quarantine\",\"private_mac\":true,") && gs.ends_with("],\"more\":true}");
    // 7. removing an approval: the preview says the device goes back to the new-device default, and it does
    let rm_dry = rule!("op=remove&kind=device_policy&target=02:00:00:00:00:a2&reason=no+longer+ours&dry_run=1").is_ok_and(|o| o.before == "full" && o.after == "quarantine");
    let rm = rule!("op=remove&kind=device_policy&target=02:00:00:00:00:a2&reason=no+longer+ours", k).is_ok() && dp::policy_basis(&mb) == (Pol::Quarantine, Basis::NewDevice);
    let removal = rm_dry && rm;
    // 8. internet_only (the asker has its rule: no approval needed), then a reboot: the journal replays the same state
    let io = nd!(&a, "value=internet_only&reason=guests+get+the+internet&permanent=true", k).is_ok_and(|o| o.before == Pol::Quarantine && o.after == Pol::InternetOnly && o.approvals == 0 && o.seq > 0)
        && dp::policy_basis(&md) == (Pol::InternetOnly, Basis::NewDevice) && dp::check(&md, Dest::Internet) && !dp::check(&md, Dest::DeviceMgmt) && !dp::check(&md, Dest::Lan)
        && !dp::check(&mc, Dest::Internet); // C is still isolated: the isolation comes first
    let same = nd!(&a, "value=internet_only&reason=guests+get+the+internet&permanent=true", k).is_ok_and(|o| o.seq == 0);
    oj::clear();
    let replayed = unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => !j.replay(&**d).damaged,
            _ => false,
        }
    };
    let reboot = io && same && replayed && oj::new_devices() == Some(Pol::InternetOnly as u8) && dp::policy_basis(&ma) == (Pol::Full, Basis::OwnerRule)
        && dp::policy_basis(&mb) == (Pol::InternetOnly, Basis::NewDevice) && oj::rule_count() == 2;
    // 9. back to full: the setting's rule is removed, the approvals stay ordinary rules
    let off = nd!(&a, "value=full&approve=02:00:00:00:00:a2&reason=open+again", k).is_err()
        && nd!(&a, "value=full&reason=open+again", k).is_ok_and(|o| o.seq > 0 && o.after == Pol::Full)
        && oj::new_devices().is_none() && dp::policy_basis(&md) == (Pol::Full, Basis::Default) && oj::device_policy(&ma) == Some(Pol::Full as u8);
    // 10. revoke-all removes the approvals and the setting in the same record
    let again = nd!(&a, "value=quarantine&reason=new+devices+wait&permanent=true", k).is_ok_and(|o| o.approvals == 0) && dp::policy_of(&md) == Pol::Quarantine;
    let revoked = rule!("op=revoke_all&reason=start+over&permanent=true", k).is_ok_and(|o| o.seq > 0) && oj::rule_count() == 0 && oj::new_devices().is_none()
        && dp::policy_basis(&ma) == (Pol::Full, Basis::Default) && dp::policy_basis(&md) == (Pol::Full, Basis::Default);
    let revoke_all = again && revoked;
    // the journal rows (a reboot, a power cut between the approvals and the setting, revoke-all, compaction, room)
    let jr = oj::newdev_rows();
    oj::clear();
    dp::load_text(b"");
    dp::reset_new();
    crate::actions::reset();
    let reset = oj::new_devices().is_none() && dp::policy_of(&md) == Pol::Full && !dp::new_more();
    let pass = dry && lockout && held && no_room && turned_on && notices && removal && reboot && off && revoke_all && jr == [true; 5] && reset;
    arch_aarch64::_print(format_args!(
        " [P-newdev] {} — finding D-01, the owner setting `new_devices` (full | internet_only | quarantine; a new device = no signed DEVICES.TXT line and no owner rule): the dry run lists the known devices and writes nothing={} | no lockout: asker not approved refused / asker without a lease refused / management path accepted, and only while it is one = {:?} | never approved by this step: isolated / quarantined / unknown device or bad request = {:?} | approvals + setting do not fit: refused, nothing changed={} | turned on (confirmation + owner key), approvals written first, the setting last={} | one notice per new restricted device, 40 invented MACs fill neither the journal nor the table (shown {} of {}, `more` set)={} | removing an approval previews and gives the new-device default={} | internet_only, then a reboot replays it={} | back to full keeps the approvals as rules={} | revoke-all removes the approvals and the setting together={} | journal: reboot / power cut between the approvals and the setting (every device as before; a torn setting record is reported) / revoke-all / compaction / room check = {:?} | tables reset={}\n",
        if pass { "PASS" } else { "FAIL" }, dry, (not_approved, no_lease, mgmt, off_mgmt), (isolated, quarantined, unknown), no_room, turned_on, total, dp::SEEN_N, notices, removal, reboot, off, revoke_all, jr, reset
    ));
    pass
}

// ---- HTP v2 paired user devices, bench `htpwire` (htppaired.rs, htpstor.rs) ----
/// Append a paired-device record (the owner confirmed or removed a device). An image without persistence keeps
/// it in the RAM journal, as `submit` does for rules. False if the journal refused it (full, rolled back, I/O).
#[cfg(feature = "htprt")]
pub fn append_paired(r: oj::Record) -> bool {
    unsafe {
        if (*core::ptr::addr_of!(J)).is_none() {
            install_ram(&[0u8; 32]);
        }
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
            (Some(j), Some(d)) => j.append(&mut **d, r).is_ok(),
            _ => false,
        }
    }
}

/// Test hook: replay the installed journal as a boot does (every owner table rebuilt from it).
#[cfg(feature = "htprt")]
pub fn replay_now() -> Option<oj::Replay> {
    unsafe {
        match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of!(DEV)).as_ref()) {
            (Some(j), Some(d)) => Some(j.replay(&**d)),
            _ => None,
        }
    }
}

/// Bench `htpcm5`: true when the owner journal is the persistent one (the node's sealed keys and the paired devices
/// are there at the next boot), false for the RAM journal.
#[cfg(feature = "htpcm5")]
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn htp_keys_persist() -> bool {
    unsafe { PERSISTENT }
}

// ---- the owner's answers about detections, feature `graphsrv` (graphlabel.rs) ----
/// Append an answer to the persistent journal. False if there is none (a RAM journal keeps nothing across a restart)
/// or it refused the record.
#[cfg(feature = "graphsrv")]
pub fn append_graph_label(r: oj::Record) -> bool {
    // SAFETY: as `submit`: Mission Control answers one request at a time, on one core.
    unsafe {
        PERSISTENT
            && match ((*core::ptr::addr_of_mut!(J)).as_mut(), (*core::ptr::addr_of_mut!(DEV)).as_mut()) {
                (Some(j), Some(d)) => j.append(&mut **d, r).is_ok(),
                _ => false,
            }
    }
}

/// Is the owner journal the persistent one (the DataVolume's), not the RAM one?
pub fn persistent() -> bool {
    unsafe { PERSISTENT }
}
