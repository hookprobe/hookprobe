// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The text of a tool's result, from typed values (the device side of an investigation's `RunTool`).
//!
//! The harness writes `RESULT <tool> <alias>: <text>` into the next call's context; this module writes
//! `<text>`. Only `lookup_exposure` is here, because it is the only tool whose result has a reference:
//! Neuro's `tools/neuro-research/exposure.py` `render`, mirrored byte for byte (`tests/results.rs` holds
//! vectors made by that script and reads its source for the fixed words).
//!
//! **Not enabled, and not gated.** Neuro's investigation model never saw this sentence: its training used one
//! fixed sentence per tool, and its gated sets used sentences written by hand. `exposure.render` was used for
//! a timing figure only. So this text is the tool's reference, kept equal to the script, and no device shows
//! it to a model until Neuro has gated device-written results (below).
//!
//! The other three read tools (`lookup_reputation`, `query_flows`, `query_dns`) have no device wording yet.
//! Neuro's models were trained and gated on sentences written by hand; a sentence a device writes from typed
//! facts is a new input to them, and Neuro's rule (2026-12-07) is that none is used before it has passed a
//! pre-registered run. So this module does not invent them.
//!
//! What a result *means* (`supports`, `clears`, `none`) is typed by the device, not read from the sentence
//! (doc 56). Neuro's rule for it, stated here because whoever fills these values must follow it: `clears`
//! needs a specific harmless explanation (the device maker's own service, a known update or content host, the
//! owner's own job). "Within its baseline" or "nothing found" is `none`, never `clears`. An exposure result
//! never clears anything: it says what devices of a class are attacked through, not that this one is safe.

use crate::{ContractError, Sink, SinkExt};

/// `exposure.py` `CLASSES`: the device classes an exposure can be stated for. Any other class is unknown.
pub const CLASSES: [&str; 10] = ["router", "edge", "nas", "camera", "printer", "media", "phone", "workstation", "server", "ics"];

/// `exposure.py` `CAVEAT`: always part of a known class's result.
pub const CAVEAT: &str = "firmware versions are rarely known at the gateway, so this says which weaknesses devices like this are often attacked through, not that this device is vulnerable";

/// Most entry techniques and product matches a result names (`most_common(3)`, `[:5]`).
pub const TOP_ENTRY_MAX: usize = 3;
pub const PRODUCT_MATCH_MAX: usize = 5;

/// What `exposure.lookup` returns. `class` outside [`CLASSES`] (or `None`) is the unknown class.
#[derive(Clone, Copy, Debug)]
pub struct Exposure<'a> {
    pub class: Option<&'a str>,
    pub entries: u32,
    pub recent: u32,
    pub ransomware: u32,
    /// Entry technique ids with their counts, most common first.
    pub top_entry: &'a [(&'a str, u32)],
    /// CVE ids that match the product, newest first.
    pub product_match: &'a [&'a str],
}

fn known(class: Option<&str>) -> Option<&str> {
    class.filter(|c| CLASSES.contains(c))
}

/// An ATT&CK technique id as the table holds them: `T` and four digits, optionally `.` and three digits.
fn technique(id: &str) -> bool {
    let b = id.as_bytes();
    let digits = |s: &[u8]| !s.is_empty() && s.iter().all(u8::is_ascii_digit);
    match b.split_first() {
        Some((b'T', rest)) => match rest.iter().position(|&c| c == b'.') {
            None => rest.len() == 4 && digits(rest),
            Some(dot) => dot == 4 && digits(rest.get(..dot).unwrap_or(&[])) && rest.len() == 8 && digits(rest.get(5..).unwrap_or(&[])),
        },
        _ => false,
    }
}

/// `CVE-` year `-` number, digits only.
fn cve(id: &str) -> bool {
    let mut parts = id.split('-');
    let digits = |s: Option<&str>, min: usize, max: usize| s.is_some_and(|s| (min..=max).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit()));
    parts.next() == Some("CVE") && digits(parts.next(), 4, 4) && digits(parts.next(), 4, 7) && parts.next().is_none()
}

/// The result text of `lookup_exposure`: `exposure.render`'s line after `RESULT lookup_exposure <alias>: `.
/// Refuses (`Invalid`) more entries than the reference ever writes and any id that is not an id, so nothing
/// but the table's own values can reach the prompt through this line.
pub fn exposure_text(e: &Exposure<'_>, out: &mut (impl Sink + ?Sized)) -> Result<(), ContractError> {
    let Some(class) = known(e.class) else {
        return out.put(b"device class unknown; no exposure can be stated.");
    };
    if e.top_entry.len() > TOP_ENTRY_MAX || e.product_match.len() > PRODUCT_MATCH_MAX || !e.top_entry.iter().all(|(t, _)| technique(t)) || !e.product_match.iter().all(|c| cve(c)) {
        return Err(ContractError::Invalid);
    }
    out.put(b"class ")?;
    out.put(class.as_bytes())?;
    out.put(b"; ")?;
    out.dec(e.entries)?;
    out.put(b" known-exploited weaknesses reachable from the network (")?;
    out.dec(e.recent)?;
    out.put(b" added in the last 2 years, ")?;
    out.dec(e.ransomware)?;
    out.put(b" used by ransomware); usual entry ")?;
    if e.top_entry.is_empty() {
        out.put(b"none")?;
    }
    for (i, (t, n)) in e.top_entry.iter().enumerate() {
        if i > 0 {
            out.put(b", ")?;
        }
        out.put(t.as_bytes())?;
        out.put(b" (")?;
        out.dec(*n)?;
        out.put(b")")?;
    }
    out.put(b". Product matches: ")?;
    if e.product_match.is_empty() {
        out.put(b"none known")?;
    }
    for (i, c) in e.product_match.iter().enumerate() {
        if i > 0 {
            out.put(b", ")?;
        }
        out.put(c.as_bytes())?;
    }
    out.put(b". Caveat: ")?;
    out.put(CAVEAT.as_bytes())?;
    out.put(b".")
}

/// The longest text [`exposure_text`] can write: every number at ten digits, three sub-technique ids, five
/// seven-digit CVE ids, the longest class name (`tests/results.rs` builds that case). The harness accepts a
/// result of at most 512 bytes (`conductor_core::limits::MAX_TOOL_RESULT`), so a result is refused there only
/// if every count is in the billions; the repository's table needs 438 bytes at most, and a table of a
/// hundred thousand rows per class would need 486.
pub const EXPOSURE_MAX: usize = 516;

/// What a result means for the investigation (doc 56). The numbers are `harness::Finding`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Meaning {
    None = 0,
    Supports = 1,
    Clears = 2,
}

/// An exposure result supports going on when the table has a known-exploited weakness that matches the
/// device's product. A class alone, an unknown class and an empty table are `none`. It never clears.
pub fn exposure_meaning(e: &Exposure<'_>) -> Meaning {
    if known(e.class).is_some() && !e.product_match.is_empty() {
        Meaning::Supports
    } else {
        Meaning::None
    }
}

/// The specific harmless explanations that let a result clear an alert (Neuro's gated brief,
/// `docs/research/neuro/data/inv-outcome-brief-v1.md`). There is no "other": anything else is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Explained {
    /// The device maker's own cloud service.
    VendorService,
    /// A known update or content-network host of the device.
    UpdateOrContentHost,
    /// The owner's own backup, scanner or job, registered with the device.
    OwnerJob,
    /// The owner confirmed it.
    OwnerConfirmed,
}

/// **Not settled: do not wire this in.** Neuro's doc 86 (2026-12-07) tested a device rule with this precedence
/// (evidence wins over an explanation) and it failed: the device cleared too rarely, because an owner's backup
/// is a large upload and an owner's scanner reaches local devices, so "evidence" by shape overrode a stated
/// harmless explanation. Which wins is open until a fresh gated run says so.
///
/// The outcome rule for every read tool, whatever its sentence: `adds_evidence` (the result adds evidence of
/// malicious or unwanted activity) is `supports`; a specific harmless explanation with no such evidence is
/// `clears`; everything else is `none`. So "not listed", "nothing found", "within its baseline" and "no
/// baseline" are `none`: the absence of bad evidence explains nothing. Evidence wins over an explanation.
pub fn meaning(adds_evidence: bool, explained: Option<Explained>) -> Meaning {
    match (adds_evidence, explained) {
        (true, _) => Meaning::Supports,
        (false, Some(_)) => Meaning::Clears,
        (false, None) => Meaning::None,
    }
}

