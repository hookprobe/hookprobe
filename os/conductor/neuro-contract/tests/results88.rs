// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Drift gate for `neuro_contract::results`: the device's tool results against Neuro's reference
//! (`tools/neuro-research/results88.py`: results87 plus the operator's rulings as typed outcomes; gated by
//! doc 91 together with the stop rule scoped by sign).
//!
//! Every vector of `docs/research/neuro/data/results88-vectors.jsonl` is reproduced: the `RESULT` line byte for
//! byte and the typed outcome, and every vector marked `error` is refused.
//!
//! A vector's facts are JSON; the device's are typed. Facts the types cannot hold (a string where a list
//! belongs, a negative count) are refused by having no typed form, which this test counts apart from those
//! the module's own code refuses.

use neuro_contract::results::*;
use neuro_contract::{ContractError, Out};
use serde_json::Value;
use std::path::Path;

/// The harness accepts a tool result of at most this many bytes (`conductor_core::limits::MAX_TOOL_RESULT`).
const MAX_TOOL_RESULT: usize = 512;

fn repo(path: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").join(path);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn line(alias: &str, f: &Facts<'_>) -> Result<(String, Meaning), ContractError> {
    let mut buf = [0u8; 2048];
    let mut out = Out { buf: &mut buf, n: 0 };
    let m = result_line(alias, f, &mut out)?;
    let n = out.n;
    Ok((String::from_utf8(buf[..n].to_vec()).unwrap(), m))
}

/// Why a vector's facts were refused.
#[derive(Debug, PartialEq)]
enum Refused {
    /// The JSON has no typed form: wrong keys, a wrong JSON type, a count below 0 or above `u32`.
    NoTypedForm,
    /// The module's own code refused it: a name outside a table, or `result` itself.
    ByModule,
}

fn keys(f: &Value, want: &[&str]) -> Result<(), Refused> {
    let o = f.as_object().ok_or(Refused::NoTypedForm)?;
    let mut have: Vec<&str> = o.keys().map(String::as_str).collect();
    have.sort_unstable();
    let mut want = want.to_vec();
    want.sort_unstable();
    if have == want {
        Ok(())
    } else {
        Err(Refused::NoTypedForm)
    }
}
fn int(f: &Value, k: &str) -> Result<u32, Refused> {
    f[k].as_u64().and_then(|v| u32::try_from(v).ok()).ok_or(Refused::NoTypedForm)
}
fn boolean(f: &Value, k: &str) -> Result<bool, Refused> {
    f[k].as_bool().ok_or(Refused::NoTypedForm)
}
fn string<'v>(f: &'v Value, k: &str) -> Result<&'v str, Refused> {
    f[k].as_str().ok_or(Refused::NoTypedForm)
}

/// The exposure table's rows the reference had when it wrote the vectors, by class, for a product that matches
/// nothing (`tests/data/EXPOSURE_VECTORS.md`, written by `exposure.py`'s `lookup`).
struct ExposureRow {
    class: String,
    numbers: [u32; 3], // entries, recent, ransomware
    top: Vec<(String, u32)>,
}

fn exposure_rows() -> Vec<ExposureRow> {
    include_str!("data/EXPOSURE_VECTORS.md")
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str::<Value>(l).expect("a lookup result"))
        .filter(|v| v["product_match"].as_array().is_some_and(Vec::is_empty))
        .map(|v| ExposureRow {
            class: v["class"].as_str().unwrap().to_string(),
            numbers: [v["entries"].as_u64().unwrap() as u32, v["recent"].as_u64().unwrap() as u32, v["ransomware"].as_u64().unwrap() as u32],
            top: v["top_entry"].as_array().unwrap().iter().map(|p| (p[0].as_str().unwrap().to_string(), p[1].as_u64().unwrap() as u32)).collect(),
        })
        .collect()
}

/// One vector through the module. `Ok` is the line and the outcome.
fn run(v: &Value, rows: &[ExposureRow]) -> Result<(String, Meaning), Refused> {
    let (tool, alias, f) = (v["tool"].as_str().unwrap(), v["alias"].as_str().unwrap(), &v["facts"]);
    let by_module = |r: Result<(String, Meaning), ContractError>| r.map_err(|_| Refused::ByModule);
    match tool {
        "lookup_reputation" => {
            keys(f, &["feeds", "category", "infra", "inbound", "blocked", "all_failed"])?;
            let (inbound, blocked, all_failed) = (boolean(f, "inbound")?, boolean(f, "blocked")?, boolean(f, "all_failed")?);
            let feeds = int(f, "feeds")?;
            let names: Vec<&str> = f["infra"].as_array().ok_or(Refused::NoTypedForm)?.iter().map(|x| x.as_str().ok_or(Refused::NoTypedForm)).collect::<Result<_, _>>()?;
            let category = Category::from_name(string(f, "category")?).ok_or(Refused::ByModule)?;
            let infra = infra::from_names(&names).ok_or(Refused::ByModule)?;
            by_module(line(alias, &Facts::Reputation(Reputation { feeds, category, infra, inbound, blocked, all_failed })))
        }
        "query_flows" => {
            keys(f, &["baseline", "new_dests", "out_pct", "local_scan", "periodic_new", "explained"])?;
            let explained = FlowsExplained::from_name(string(f, "explained")?).ok_or(Refused::ByModule)?;
            let x = Flows { baseline: boolean(f, "baseline")?, new_dests: int(f, "new_dests")?, out_pct: int(f, "out_pct")?, local_scan: boolean(f, "local_scan")?, periodic_new: boolean(f, "periodic_new")?, explained };
            by_module(line(alias, &Facts::Flows(x)))
        }
        "query_dns" => {
            keys(f, &["lookups", "failed_pct", "new_names", "generated", "generated_contacted", "long_subdomains", "vendor_only"])?;
            let d = Dns {
                lookups: int(f, "lookups")?,
                failed_pct: int(f, "failed_pct")?,
                new_names: int(f, "new_names")?,
                generated: int(f, "generated")?,
                generated_contacted: boolean(f, "generated_contacted")?,
                long_subdomains: boolean(f, "long_subdomains")?,
                vendor_only: boolean(f, "vendor_only")?,
            };
            by_module(line(alias, &Facts::Dns(d)))
        }
        "lookup_exposure" => {
            keys(f, &["class", "product"])?;
            let (class, product) = (string(f, "class")?, string(f, "product")?);
            // The lookup is the table's (not in this crate). The vectors use no product or one that matches
            // nothing, so the row is the class's.
            assert!(product.is_empty() || product == "unknown product x1" || product == "Nimbus HomeCam 2", "a vector with a product that may match needs the lookup's result: {v}");
            if class == "unknown" {
                return by_module(line(alias, &Facts::Exposure(Exposure { class: None, entries: 0, recent: 0, ransomware: 0, top_entry: &[], product_match: &[], automatable: None })));
            }
            if !CLASSES.contains(&class) {
                return Err(Refused::ByModule);
            }
            let row = rows.iter().find(|r| r.class == class).unwrap_or_else(|| panic!("no exposure row for class {class}"));
            let top: Vec<(&str, u32)> = row.top.iter().map(|(t, n)| (t.as_str(), *n)).collect();
            by_module(line(alias, &Facts::Exposure(Exposure { class: Some(class), entries: row.numbers[0], recent: row.numbers[1], ransomware: row.numbers[2], top_entry: &top, product_match: &[], automatable: None })))
        }
        other => panic!("a tool this module does not have: {other}"),
    }
}

fn name(m: Meaning) -> &'static str {
    match m {
        Meaning::None => "none",
        Meaning::Supports => "supports",
        Meaning::Clears => "clears",
    }
}

#[test]
fn every_vector_of_results88_is_reproduced_and_every_invalid_one_refused() {
    let file = repo("docs/research/neuro/data/results88-vectors.jsonl");
    let rows = exposure_rows();
    let (mut ok, mut refused_typed, mut refused_module, mut longest) = (0usize, 0usize, 0usize, 0usize);
    let mut per_tool = std::collections::BTreeMap::<String, [usize; 3]>::new();
    for (i, l) in file.lines().enumerate() {
        let v: Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("vector {}: {e}", i + 1));
        let tool = v["tool"].as_str().unwrap().to_string();
        let got = run(&v, &rows);
        if v["error"].as_bool() == Some(true) {
            match got {
                Err(Refused::NoTypedForm) => refused_typed += 1,
                Err(Refused::ByModule) => refused_module += 1,
                Ok((line, _)) => panic!("vector {}: invalid facts were written as `{line}`: {v}", i + 1),
            }
            continue;
        }
        let (line, meaning) = got.unwrap_or_else(|e| panic!("vector {}: valid facts refused ({e:?}): {v}", i + 1));
        assert_eq!(line, v["line"].as_str().unwrap(), "vector {}", i + 1);
        assert_eq!(name(meaning), v["outcome"].as_str().unwrap(), "vector {}: {line}", i + 1);
        // Neuro's reported-only reading differs from the gated one only where the owner's provider would clear.
        let text = line.split_once(": ").unwrap().1;
        assert!(text.len() <= MAX_TOOL_RESULT, "vector {}: {} bytes", i + 1, text.len());
        longest = longest.max(text.len());
        per_tool.entry(tool).or_default()[meaning as usize] += 1;
        ok += 1;
    }
    // The file Neuro gated with: 569 vectors, 75 of them invalid facts.
    assert_eq!((ok + refused_typed + refused_module, refused_typed + refused_module), (1639, 657), "the vector file changed: read Neuro's note before changing these counts");
    println!("results88: {ok} lines and outcomes reproduced; {} invalid refused ({refused_module} by the module, {refused_typed} with no typed form); longest text {longest} bytes", refused_typed + refused_module);
    for (tool, [none, supports, clears]) in &per_tool {
        println!("  {tool}: none {none}, supports {supports}, clears {clears}");
    }
    // Every outcome of every tool that can have it is in the file.
    for tool in ["lookup_reputation", "query_flows", "query_dns"] {
        assert!(per_tool[tool].iter().all(|&n| n > 0), "{tool}: {:?}", per_tool[tool]);
    }
}

#[test]
fn the_fixed_words_are_the_references() {
    let (r86, r87) = (repo("tools/neuro-research/results86.py"), repo("tools/neuro-research/results87.py"));
    let r88 = repo("tools/neuro-research/results88.py");
    for (name, words, _) in CATEGORIES {
        assert!(r86.contains(&format!("\"{name}\": \"{words}\"")), "results86.CAT no longer has {name}: {words}");
    }
    for (name, words, _) in infra::TABLE {
        assert!(r86.contains(&format!("\"{name}\": \"{words}\"")), "results86.INFRA no longer has {name}: {words}");
    }
    // The order a result names the lists in is INFRA's.
    let order: Vec<usize> = infra::TABLE.iter().map(|t| r86.find(&format!("\"{}\": \"{}\"", t.0, t.1)).unwrap()).collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "results86.INFRA's order changed");
    assert!(r86.contains("CLEARS_INFRA = {\"vendor_cloud\", \"update_host\", \"cdn\"}"));
    assert_eq!(infra::CLEARS, infra::VENDOR_CLOUD | infra::UPDATE_HOST | infra::CDN);
    assert!(r86.contains("NUM = [\"no\", \"one\", \"two\", \"three\", \"four\", \"five\", \"six\", \"seven\", \"eight\", \"nine\", \"ten\"]"));
    for words in [
        "listed on %s as %s",
        "; the address is %s",
        "%s, not on any feed",
        "not on any feed; no other record",
        "the device started connecting to other local devices",
        "the device opened connections to %d new hosts since the event",
        "outbound traffic from the device is %d times its usual volume for this hour",
        "new periodic connections started from the device",
        "no baseline for this device yet; %s since the event",
        "%s since the event; outbound volume %d%% of its usual for this hour",
        "%d random-looking names, %s",
        "one resolved and was contacted",
        "none was contacted",
        "a burst of long subdomains of one domain, like data in names",
        "%d%% of %d lookups failed",
        "only the vendor's own update and telemetry names",
        "%d lookups, %s seen for the first time, %d%% failed",
        "f[\"new_dests\"] >= 10",
        "f[\"out_pct\"] >= 300",
        "f[\"generated\"] >= 5",
        "f[\"lookups\"] >= 20 and f[\"failed_pct\"] > 50",
    ] {
        assert!(r86.contains(words), "results86.py no longer has `{words}`: update neuro_contract::results with it");
    }
    assert_eq!((NEW_HOSTS_SUPPORT, OUT_PCT_SUPPORT, GENERATED_SUPPORT, FAILED_LOOKUPS_MIN, FAILED_PCT_SUPPORT), (10, 300, 5, 20, 50));
    for words in [
        "\"owner_job\": \"the traffic matches a job the owner registered for this device\"",
        "\"vendor_endpoints\": \"only the device's known update and cloud endpoints appear\"",
        "it reached other local devices",
        "%s since the event",
        "outbound volume is %d times its usual for this hour",
        "it started new periodic connections",
        "if f[\"new_dests\"]:",
        "return \"; \".join([EXPL[f[\"explained\"]]] + facts), \"clears\"",
    ] {
        assert!(r87.contains(words), "results87.py no longer has `{words}`: update neuro_contract::results with it");
    }
    for words in [
        "f[\"feeds\"] and f[\"category\"] in (\"scanner\", \"bruteforce\") and f[\"inbound\"] and f[\"blocked\"] and f[\"all_failed\"]",
        "return line + \"; the inbound attempts were blocked and all failed\", \"clears\"",
        "if f[\"feeds\"] == 0 and \"isp\" in f[\"infra\"]:",
        "if (f[\"blocked\"] or f[\"all_failed\"]) and not f[\"inbound\"]:",
        "if tool == \"query_dns\" and f[\"vendor_only\"] and not f[\"long_subdomains\"]:",
        "if f[\"generated\"] >= 5:",
        "%d random-looking names, all of them the vendor's own, an update service's or a content \"\n                    \"network's",
        "RESULT query_dns %s: only the vendor's own update and telemetry names",
        "return results87.result(tool, alias, f)",
    ] {
        assert!(r88.contains(words), "results88.py no longer has `{words}`: update neuro_contract::results with it");
    }
}

#[test]
fn the_rules_by_name() {
    let plain = |feeds, category, infra| Reputation { feeds, category, infra, inbound: false, blocked: false, all_failed: false };
    let rep = |feeds, category, infra| line("R1", &Facts::Reputation(plain(feeds, category, infra)));
    // Listed wins over what else the address is.
    assert_eq!(rep(2, Some(Category::Botnet), infra::VENDOR_CLOUD).unwrap().1, Meaning::Supports);
    // A hosting provider explains nothing; neither does "not listed".
    for i in [0, infra::HOSTING] {
        assert_eq!(rep(0, None, i).unwrap().1, Meaning::None, "infra {i}");
    }
    // The owner's provider clears as the vendor's cloud, an update service and a content network do (R3),
    // but not when a feed lists the address.
    for i in [infra::VENDOR_CLOUD, infra::UPDATE_HOST, infra::CDN, infra::CDN | infra::ISP, infra::ISP, infra::ISP | infra::HOSTING] {
        assert_eq!(rep(0, None, i).unwrap().1, Meaning::Clears, "infra {i}");
    }
    assert_eq!(rep(2, Some(Category::Spam), infra::ISP).unwrap().1, Meaning::Supports);
    // R1: a scanner or password guessing that came in, was blocked and failed every time clears, and the
    // sentence says why. One of the three missing, or another category, and it supports as before.
    for cat in [Category::Scanner, Category::Bruteforce] {
        let all = Reputation { inbound: true, blocked: true, all_failed: true, ..plain(6, Some(cat), 0) };
        let (l, m) = line("R1", &Facts::Reputation(all)).unwrap();
        assert_eq!(m, Meaning::Clears, "{l}");
        assert!(l.ends_with("; the inbound attempts were blocked and all failed"), "{l}");
        for part in [Reputation { blocked: false, ..all }, Reputation { all_failed: false, ..all }, Reputation { inbound: false, blocked: false, all_failed: false, ..all }] {
            let (l, m) = line("R1", &Facts::Reputation(part)).unwrap();
            assert_eq!(m, Meaning::Supports, "{l}");
            assert!(!l.contains("blocked"), "{l}");
        }
    }
    for cat in [Category::MalwareC2, Category::Botnet, Category::Phishing, Category::Spam] {
        let all = Reputation { inbound: true, blocked: true, all_failed: true, ..plain(6, Some(cat), 0) };
        assert_eq!(line("R1", &Facts::Reputation(all)).unwrap().1, Meaning::Supports, "{cat:?}");
    }
    // Refused: a category without a feed and a feed without a category, three lists, an unknown bit, and
    // blocked or failed traffic that is not inbound.
    for bad in [rep(0, Some(Category::Spam), 0), rep(1, None, 0), rep(0, None, 7), rep(0, None, 32)] {
        assert_eq!(bad.err(), Some(ContractError::Invalid));
    }
    for bad in [Reputation { blocked: true, ..plain(0, None, 0) }, Reputation { all_failed: true, ..plain(0, None, 0) }] {
        assert_eq!(line("R1", &Facts::Reputation(bad)).err(), Some(ContractError::Invalid));
    }
    assert_eq!(infra::from_names(&["none", "cdn"]), None);
    assert_eq!(infra::from_names(&["cdn", "cdn"]), None);
    assert_eq!(infra::from_names(&[]), None);
    assert_eq!(infra::from_names(&["isp", "cdn"]), Some(infra::ISP | infra::CDN));

    // Flows: the owner's job clears whatever the shape (the rule doc 86 had the other way round).
    let shape = Flows { baseline: true, new_dests: 40, out_pct: 640, local_scan: true, periodic_new: true, explained: None };
    assert_eq!(line("H1", &Facts::Flows(shape)).unwrap().1, Meaning::Supports);
    for why in [FlowsExplained::OwnerJob, FlowsExplained::VendorEndpoints] {
        let (l, m) = line("H1", &Facts::Flows(Flows { explained: Some(why), ..shape })).unwrap();
        assert_eq!(m, Meaning::Clears, "{l}");
        assert!(l.contains("it reached other local devices") && l.contains("6 times its usual"), "{l}");
    }
    let quiet = Flows { baseline: true, new_dests: 1, out_pct: 100, local_scan: false, periodic_new: false, explained: None };
    assert_eq!(line("H1", &Facts::Flows(quiet)).unwrap(), ("RESULT query_flows H1: one new destination since the event; outbound volume 100% of its usual for this hour".to_string(), Meaning::None));
    assert_eq!(line("H1", &Facts::Flows(Flows { baseline: false, out_pct: 0, ..quiet })).unwrap().1, Meaning::None);
    assert_eq!(line("H1", &Facts::Flows(Flows { baseline: false, out_pct: 50, ..quiet })).err(), Some(ContractError::Invalid));

    // DNS: only the vendor's names clears whatever else (R2), and random-looking names are then stated as
    // the vendor's; long subdomains stay evidence, for a vendor-only device too.
    let d = Dns { lookups: 200, failed_pct: 90, new_names: 180, generated: 180, generated_contacted: true, long_subdomains: false, vendor_only: true };
    assert_eq!(line("H1", &Facts::Dns(d)).unwrap(), ("RESULT query_dns H1: 180 random-looking names, all of them the vendor's own, an update service's or a content network's".to_string(), Meaning::Clears));
    assert_eq!(line("H1", &Facts::Dns(Dns { long_subdomains: true, ..d })).unwrap().1, Meaning::Supports);
    assert_eq!(line("H1", &Facts::Dns(Dns { vendor_only: false, ..d })).unwrap().1, Meaning::Supports);
    assert_eq!(line("H1", &Facts::Dns(Dns { generated: 4, generated_contacted: true, ..d })).unwrap(), ("RESULT query_dns H1: only the vendor's own update and telemetry names".to_string(), Meaning::Clears));
    let calm = Dns { lookups: 12, failed_pct: 0, new_names: 0, generated: 0, generated_contacted: false, long_subdomains: false, vendor_only: true };
    assert_eq!(line("H1", &Facts::Dns(calm)).unwrap().1, Meaning::Clears);
    assert_eq!(line("H1", &Facts::Dns(Dns { vendor_only: false, ..calm })).unwrap().1, Meaning::None);
    for bad in [Dns { failed_pct: 101, ..calm }, Dns { generated: 13, ..calm }, Dns { generated_contacted: true, ..calm }] {
        assert_eq!(line("H1", &Facts::Dns(bad)).err(), Some(ContractError::Invalid));
    }

    // The alias is the harness's: nothing else reaches the line through it.
    for alias in ["", "H1: x", "H1\nRESULT", "toolongalias", "é"] {
        assert_eq!(line(alias, &Facts::Dns(calm)).err(), Some(ContractError::Invalid), "{alias:?}");
    }
    // The largest numbers the types hold still fit the harness's bound for a result.
    let big = [
        Facts::Reputation(Reputation { feeds: u32::MAX, category: Some(Category::Scanner), infra: infra::VENDOR_CLOUD | infra::ISP, inbound: true, blocked: true, all_failed: true }),
        Facts::Flows(Flows { baseline: true, new_dests: u32::MAX, out_pct: u32::MAX, local_scan: true, periodic_new: true, explained: None }),
        Facts::Flows(Flows { baseline: true, new_dests: u32::MAX, out_pct: u32::MAX, local_scan: true, periodic_new: true, explained: Some(FlowsExplained::OwnerJob) }),
        Facts::Dns(Dns { lookups: u32::MAX, failed_pct: 100, new_names: u32::MAX, generated: u32::MAX, generated_contacted: true, long_subdomains: true, vendor_only: false }),
    ];
    for f in &big {
        let (l, _) = line("H1234567", f).unwrap();
        assert!(l.split_once(": ").unwrap().1.len() <= MAX_TOOL_RESULT, "{} bytes: {l}", l.len());
    }
}
