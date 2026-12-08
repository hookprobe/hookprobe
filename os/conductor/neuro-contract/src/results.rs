// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A tool's result as the device writes it, from typed facts (the device side of an investigation's `RunTool`).
//!
//! The harness writes `RESULT <tool> <alias>: <text>` into the next call's context and types what the result
//! means (`supports`, `clears`, `none`; doc 56). This module writes the text and the meaning for the four read
//! tools, from fixed tables. It mirrors Neuro's reference byte for byte: `tools/neuro-research/results88.py`
//! (`results87.py`, itself `results86.py` with one changed rule, plus the operator's rulings of 2026-12-07 as
//! typed outcomes) and, for `lookup_exposure`, `exposure.py`'s `render`.
//!
//! **Gated.** Neuro's doc 91 (2026-12-07) passed its five criteria on a fresh sealed set with these tables,
//! the investigation model ftN and the stop rule scoped by sign. The tables are not safe with the older stop
//! rule (any first result typed `clears` ends the investigation): doc 90 failed on exactly that, with more
//! investigations stopped wrongly on windows of several cards. The history before: doc 87 passed with
//! results87; doc 86 failed with one flows rule the other way round.
//!
//! **Drift gate.** `tests/results88.rs` reproduces every vector of
//! `docs/research/neuro/data/results88-vectors.jsonl` (the line and the outcome; invalid facts must be
//! refused) and reads the three scripts for the fixed words.
//!
//! **The rules, per tool** (they differ, so there is no one rule above them):
//! - `lookup_reputation`: listed on a feed is `supports`, whatever else the address is, with one exception
//!   (ruling R1): a scanner or a source of password guessing whose traffic is inbound, was blocked on the wire
//!   and failed in every attempt is `clears`, and the sentence says so. Not listed and the device maker's
//!   cloud, an update service, a content network or the owner's internet provider (ruling R3) is `clears`.
//!   Not listed and a hosting provider or nothing is `none`. The three facts about the inbound traffic come
//!   from the job's own alert card, not from a feed.
//! - `query_flows`: explained by the owner's registered job or by the device's own vendor endpoints is
//!   `clears`, whatever the shape; the shape is then stated as plain facts. Unexplained with a shape (local
//!   scan, ten or more new hosts, three times the usual volume, new periodic connections) is `supports`.
//!   Anything else is `none`.
//! - `query_dns`: a device that asks only for its vendor's names and sends no long subdomains is `clears`
//!   (ruling R2), also when the names look random or most lookups fail; random-looking names are then stated
//!   as the vendor's. Otherwise random-looking names, long subdomains or mostly failed lookups are `supports`,
//!   else `none`. Long subdomains stay evidence for every device.
//! - `lookup_exposure`: a known-exploited weakness that matches the product is `supports`. It never clears
//!   (ruling R4 is a stop without `clears` and is not typed here).
//!
//! Invalid facts are refused (`ContractError::Invalid`); the harness then writes no `RESULT` line and types
//! `none`. Nothing here takes text from outside: every word is this module's, the numbers are the caller's.
//!
//! **Not wired.** Nothing on a device fills these facts yet: the reputation lists, the flow baseline, the DNS
//! log's counts and the exposure table are the kernel's to provide (`KERNEL_REQUESTS.md`). Neuro's caveat
//! stands: after any result the investigation model picks the right next step in about one case in five, and
//! the whole system beats "always none" by 0.058, which comes from the stop rule.

use crate::{ContractError, Sink, SinkExt};

/// `exposure.py` `CLASSES`: the device classes an exposure can be stated for. Any other class is unknown.
pub const CLASSES: [&str; 10] = ["router", "edge", "nas", "camera", "printer", "media", "phone", "workstation", "server", "ics"];

/// `exposure.py` `CAVEAT`: always part of a known class's result.
pub const CAVEAT: &str = "firmware versions are rarely known at the gateway, so this says which weaknesses devices like this are often attacked through, not that this device is vulnerable";

/// `exposure93.py` `CLAUSE`, after its count: the words of the one clause doc 93 added.
pub const AUTOMATABLE: &str = " exploitable automatically according to CISA";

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
    /// `exposure93.py`: how many of the class's entries CISA marks as exploitable automatically (SSVC
    /// "Automatable: yes"; Neuro's doc 92 table, `entry-paths-v2.json`). `Some` writes the clause Neuro's doc
    /// 93 gated (2026-12-08: no harm, and no effect on the model's next step; it is there for the owner's
    /// reading). `None` writes the sentence as it was before, which the earlier vector files still hold; a
    /// device whose table has the count gives `Some`. Like the ransomware count it is about the class, never
    /// about this device. An unknown class has no clause either way.
    pub automatable: Option<u32>,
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
    out.put(b" used by ransomware")?;
    if let Some(n) = e.automatable {
        out.put(b", ")?;
        out.dec(n)?;
        out.put(AUTOMATABLE.as_bytes())?;
    }
    out.put(b"); usual entry ")?;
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

/// The longest text [`exposure_text`] can write: every number at ten digits, the clause of doc 93, three
/// sub-technique ids, five seven-digit CVE ids, the longest class name (`tests/results.rs` builds that case).
/// The harness accepts a result of at most 640 bytes (`conductor_core::limits::MAX_TOOL_RESULT`, raised from
/// 512 with this clause), so no result this function writes is refused there for its size. Before the
/// clause the repository's table needed 438 bytes at most; with it the longest line of Neuro's doc 93
/// vectors is 498, which left 14 bytes under the old limit and would have failed with one more digit or two.
pub const EXPOSURE_MAX: usize = 572;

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

// ---- lookup_reputation, query_flows, query_dns: results88.py ----

/// `results86.NUM`: a count up to ten is written as a word.
const NUM: [&str; 11] = ["no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];

fn num(n: u32, out: &mut (impl Sink + ?Sized)) -> Result<(), ContractError> {
    match NUM.get(n as usize) {
        Some(w) => out.put(w.as_bytes()),
        None => out.dec(n),
    }
}

/// `results86.plural`: `one name`, `no names`, `12 names`.
fn plural(n: u32, word: &str, out: &mut (impl Sink + ?Sized)) -> Result<(), ContractError> {
    num(n, out)?;
    out.put(b" ")?;
    out.put(word.as_bytes())?;
    if n != 1 {
        out.put(b"s")?;
    }
    Ok(())
}

/// Writes `; ` between parts.
struct Parts(bool);
impl Parts {
    fn next(&mut self, out: &mut (impl Sink + ?Sized)) -> Result<(), ContractError> {
        if self.0 {
            out.put(b"; ")?;
        }
        self.0 = true;
        Ok(())
    }
}

/// What a threat feed lists an address as (`results86.CAT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    MalwareC2,
    Botnet,
    Scanner,
    Phishing,
    Bruteforce,
    Spam,
}

/// `results86.CAT`: the fact's name, the words, the value.
pub const CATEGORIES: [(&str, &str, Category); 6] = [
    ("malware_c2", "malware infrastructure", Category::MalwareC2),
    ("botnet", "a botnet controller", Category::Botnet),
    ("scanner", "a scanner seen attacking other networks", Category::Scanner),
    ("phishing", "phishing infrastructure", Category::Phishing),
    ("bruteforce", "a source of password-guessing attacks", Category::Bruteforce),
    ("spam", "a spam source", Category::Spam),
];

impl Category {
    /// The fact's name: `Some(None)` for `none`, `None` for a name the table does not have.
    pub fn from_name(name: &str) -> Option<Option<Self>> {
        if name == "none" {
            return Some(None);
        }
        CATEGORIES.iter().find(|c| c.0 == name).map(|c| Some(c.2))
    }
    fn words(self) -> &'static str {
        CATEGORIES.iter().find(|c| c.2 == self).map_or("", |c| c.1)
    }
}

/// The known-infrastructure lists an address or name is on, as bits (`results86.INFRA`, in its order).
pub mod infra {
    pub const VENDOR_CLOUD: u8 = 1;
    pub const UPDATE_HOST: u8 = 2;
    pub const CDN: u8 = 4;
    pub const ISP: u8 = 8;
    pub const HOSTING: u8 = 16;
    pub const ALL: u8 = 31;
    /// `results86.CLEARS_INFRA`: the lists that are a specific harmless explanation.
    pub const CLEARS: u8 = VENDOR_CLOUD | UPDATE_HOST | CDN;
    /// The fact's name, the words, the bit; the order a result names them in.
    pub const TABLE: [(&str, &str, u8); 5] = [
        ("vendor_cloud", "the device maker's own cloud service", VENDOR_CLOUD),
        ("update_host", "a known software update service", UPDATE_HOST),
        ("cdn", "a large content network", CDN),
        ("isp", "part of the owner's internet provider's network", ISP),
        ("hosting", "a shared hosting provider", HOSTING),
    ];
    /// At most this many lists in one result.
    pub const MAX: u32 = 2;

    /// The fact as the reference takes it: `["none"]` alone, or one or two distinct names of the table.
    pub fn from_names(names: &[&str]) -> Option<u8> {
        if names == ["none"] {
            return Some(0);
        }
        if names.is_empty() || names.len() > MAX as usize {
            return None;
        }
        let mut bits = 0u8;
        for n in names {
            let bit = TABLE.iter().find(|t| t.0 == *n)?.2;
            if bits & bit != 0 {
                return None;
            }
            bits |= bit;
        }
        Some(bits)
    }
}

/// `lookup_reputation`'s facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reputation {
    /// Threat feeds that list it.
    pub feeds: u32,
    /// What they list it as; `None` exactly when `feeds` is 0.
    pub category: Option<Category>,
    /// [`infra`] bits, at most two.
    pub infra: u8,
    /// The job's alert card shows inbound traffic from this address toward an inside host.
    pub inbound: bool,
    /// The wire dropped or rate-limited that inbound traffic. Only with `inbound`.
    pub blocked: bool,
    /// Every inbound attempt failed and nothing shows the address reaching the inside host. Only with
    /// `inbound`.
    pub all_failed: bool,
}

/// Why a device's flows are no surprise (`query_flows`' `explained`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowsExplained {
    /// The traffic matches a job the owner registered for this device.
    OwnerJob,
    /// Only the device's known update and cloud endpoints appear.
    VendorEndpoints,
}

impl FlowsExplained {
    /// The fact's name: `Some(None)` for `none`, `None` for any other name.
    pub fn from_name(name: &str) -> Option<Option<Self>> {
        match name {
            "none" => Some(None),
            "owner_job" => Some(Some(Self::OwnerJob)),
            "vendor_endpoints" => Some(Some(Self::VendorEndpoints)),
            _ => None,
        }
    }
    /// `results87.EXPL`.
    fn words(self) -> &'static str {
        match self {
            Self::OwnerJob => "the traffic matches a job the owner registered for this device",
            Self::VendorEndpoints => "only the device's known update and cloud endpoints appear",
        }
    }
}

/// `query_flows`' facts, since the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flows {
    /// The device has a baseline.
    pub baseline: bool,
    /// Destinations the device never contacted before.
    pub new_dests: u32,
    /// Outbound volume as a percentage of its usual for this hour; 0 without a baseline.
    pub out_pct: u32,
    /// It reached ten or more local devices on a service port.
    pub local_scan: bool,
    /// New periodic connections started.
    pub periodic_new: bool,
    pub explained: Option<FlowsExplained>,
}

/// `query_dns`' facts, since the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dns {
    pub lookups: u32,
    /// 0 to 100.
    pub failed_pct: u32,
    /// Names never seen from this device.
    pub new_names: u32,
    /// Random-looking names; at most `lookups`.
    pub generated: u32,
    /// One of them resolved and was contacted (only with `generated` above 0).
    pub generated_contacted: bool,
    /// A burst of long subdomains of one domain.
    pub long_subdomains: bool,
    /// Every name is the device maker's, an update service's or a content network's.
    pub vendor_only: bool,
}

/// The thresholds of the tables (`results86.flows`, `results86.dns`).
pub const NEW_HOSTS_SUPPORT: u32 = 10;
pub const OUT_PCT_SUPPORT: u32 = 300;
pub const GENERATED_SUPPORT: u32 = 5;
pub const FAILED_LOOKUPS_MIN: u32 = 20;
pub const FAILED_PCT_SUPPORT: u32 = 50;

fn reputation(f: &Reputation, out: &mut (impl Sink + ?Sized)) -> Result<Meaning, ContractError> {
    if (f.feeds == 0) != f.category.is_none() || f.infra & !infra::ALL != 0 || f.infra.count_ones() > infra::MAX || ((f.blocked || f.all_failed) && !f.inbound) {
        return Err(ContractError::Invalid);
    }
    let what = |out: &mut dyn Sink| -> Result<(), ContractError> {
        let mut first = true;
        for (_, words, bit) in infra::TABLE {
            if f.infra & bit != 0 {
                if !first {
                    out.put(b" and ")?;
                }
                first = false;
                out.put(words.as_bytes())?;
            }
        }
        Ok(())
    };
    if let Some(cat) = f.category {
        out.put(b"listed on ")?;
        plural(f.feeds, "threat feed", out)?;
        out.put(b" as ")?;
        out.put(cat.words().as_bytes())?;
        if f.infra != 0 {
            out.put(b"; the address is ")?;
            what(&mut Dyn(out))?;
        }
        // Ruling R1 (results88): background scanning that was blocked and failed.
        if matches!(cat, Category::Scanner | Category::Bruteforce) && f.inbound && f.blocked && f.all_failed {
            out.put(b"; the inbound attempts were blocked and all failed")?;
            return Ok(Meaning::Clears);
        }
        return Ok(Meaning::Supports);
    }
    if f.infra != 0 {
        what(&mut Dyn(out))?;
        out.put(b", not on any feed")?;
        // Ruling R3 (results88): the owner's internet provider clears as the other three do.
        return Ok(if f.infra & (infra::CLEARS | infra::ISP) != 0 { Meaning::Clears } else { Meaning::None });
    }
    out.put(b"not on any feed; no other record")?;
    Ok(Meaning::None)
}

/// A sized wrapper, so a closure can take any sink as `&mut dyn Sink`.
struct Dyn<'a, S: Sink + ?Sized>(&'a mut S);
impl<S: Sink + ?Sized> Sink for Dyn<'_, S> {
    fn put(&mut self, s: &[u8]) -> Result<(), ContractError> {
        self.0.put(s)
    }
}

fn flows(f: &Flows, out: &mut (impl Sink + ?Sized)) -> Result<Meaning, ContractError> {
    if !f.baseline && f.out_pct != 0 {
        return Err(ContractError::Invalid);
    }
    let much = f.baseline && f.out_pct >= OUT_PCT_SUPPORT;
    let mut parts = Parts(false);
    // Explained (results87.flows): the explanation first, then the shape as plain facts. It clears.
    if let Some(why) = f.explained {
        parts.next(out)?;
        out.put(why.words().as_bytes())?;
        if f.local_scan {
            parts.next(out)?;
            out.put(b"it reached other local devices")?;
        }
        if f.new_dests > 0 {
            parts.next(out)?;
            plural(f.new_dests, "new destination", out)?;
            out.put(b" since the event")?;
        }
        if much {
            parts.next(out)?;
            out.put(b"outbound volume is ")?;
            out.dec(f.out_pct / 100)?;
            out.put(b" times its usual for this hour")?;
        }
        if f.periodic_new {
            parts.next(out)?;
            out.put(b"it started new periodic connections")?;
        }
        return Ok(Meaning::Clears);
    }
    // Unexplained (results86.flows): a shape supports.
    if f.local_scan {
        parts.next(out)?;
        out.put(b"the device started connecting to other local devices")?;
    }
    if f.new_dests >= NEW_HOSTS_SUPPORT {
        parts.next(out)?;
        out.put(b"the device opened connections to ")?;
        out.dec(f.new_dests)?;
        out.put(b" new hosts since the event")?;
    }
    if much {
        parts.next(out)?;
        out.put(b"outbound traffic from the device is ")?;
        out.dec(f.out_pct / 100)?;
        out.put(b" times its usual volume for this hour")?;
    }
    if f.periodic_new {
        parts.next(out)?;
        out.put(b"new periodic connections started from the device")?;
    }
    if parts.0 {
        return Ok(Meaning::Supports);
    }
    if !f.baseline {
        out.put(b"no baseline for this device yet; ")?;
        plural(f.new_dests, "new destination", out)?;
        out.put(b" since the event")?;
        return Ok(Meaning::None);
    }
    plural(f.new_dests, "new destination", out)?;
    out.put(b" since the event; outbound volume ")?;
    out.dec(f.out_pct)?;
    out.put(b"% of its usual for this hour")?;
    Ok(Meaning::None)
}

fn dns(f: &Dns, out: &mut (impl Sink + ?Sized)) -> Result<Meaning, ContractError> {
    if f.failed_pct > 100 || f.generated > f.lookups || (f.generated_contacted && f.generated == 0) {
        return Err(ContractError::Invalid);
    }
    // Ruling R2 (results88): only the vendor's names and no long subdomains clears, whatever else.
    if f.vendor_only && !f.long_subdomains {
        if f.generated >= GENERATED_SUPPORT {
            out.dec(f.generated)?;
            out.put(b" random-looking names, all of them the vendor's own, an update service's or a content network's")?;
        } else {
            out.put(b"only the vendor's own update and telemetry names")?;
        }
        return Ok(Meaning::Clears);
    }
    let mut parts = Parts(false);
    if f.generated >= GENERATED_SUPPORT {
        parts.next(out)?;
        out.dec(f.generated)?;
        out.put(b" random-looking names, ")?;
        out.put(if f.generated_contacted { &b"one resolved and was contacted"[..] } else { &b"none was contacted"[..] })?;
    }
    if f.long_subdomains {
        parts.next(out)?;
        out.put(b"a burst of long subdomains of one domain, like data in names")?;
    }
    if f.lookups >= FAILED_LOOKUPS_MIN && f.failed_pct > FAILED_PCT_SUPPORT {
        parts.next(out)?;
        out.dec(f.failed_pct)?;
        out.put(b"% of ")?;
        out.dec(f.lookups)?;
        out.put(b" lookups failed")?;
    }
    if parts.0 {
        return Ok(Meaning::Supports);
    }
    out.dec(f.lookups)?;
    out.put(b" lookups, ")?;
    plural(f.new_names, "name", out)?;
    out.put(b" seen for the first time, ")?;
    out.dec(f.failed_pct)?;
    out.put(b"% failed")?;
    Ok(Meaning::None)
}

/// One read tool's typed facts.
#[derive(Clone, Copy, Debug)]
pub enum Facts<'a> {
    Reputation(Reputation),
    Flows(Flows),
    Dns(Dns),
    Exposure(Exposure<'a>),
}

impl Facts<'_> {
    /// The tool's name in the `RESULT` line (Neuro's `inv_contract_gen.json`).
    pub fn tool(&self) -> &'static str {
        match self {
            Facts::Reputation(_) => "lookup_reputation",
            Facts::Flows(_) => "query_flows",
            Facts::Dns(_) => "query_dns",
            Facts::Exposure(_) => "lookup_exposure",
        }
    }
}

/// The result's text (what follows `RESULT <tool> <alias>: `) and what it means. `Invalid` for facts the
/// reference refuses: the caller then writes no `RESULT` line and types `none`. On an error `out` may hold a
/// partial text, which the caller discards.
pub fn result(f: &Facts<'_>, out: &mut (impl Sink + ?Sized)) -> Result<Meaning, ContractError> {
    match f {
        Facts::Reputation(r) => reputation(r, out),
        Facts::Flows(x) => flows(x, out),
        Facts::Dns(d) => dns(d, out),
        Facts::Exposure(e) => {
            exposure_text(e, out)?;
            Ok(exposure_meaning(e))
        }
    }
}

/// The longest alias a `RESULT` line names (the harness's own bound for an entity alias).
pub const ALIAS_MAX: usize = 8;

/// The whole line, `RESULT <tool> <alias>: <text>`, and what it means. The alias is the harness's (a letter
/// and digits); anything else is refused, so no outside text reaches the line through it.
pub fn result_line(alias: &str, f: &Facts<'_>, out: &mut (impl Sink + ?Sized)) -> Result<Meaning, ContractError> {
    if alias.is_empty() || alias.len() > ALIAS_MAX || !alias.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return Err(ContractError::Invalid);
    }
    out.put(b"RESULT ")?;
    out.put(f.tool().as_bytes())?;
    out.put(b" ")?;
    out.put(alias.as_bytes())?;
    out.put(b": ")?;
    result(f, out)
}
