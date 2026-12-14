// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Drift gate for the one clause Neuro's doc 93 added to a `lookup_exposure` result (2026-12-08, PASS): the
//! count of the class's weaknesses that CISA marks as exploitable automatically.
//!
//! Vectors: `docs/research/neuro/data/results93-vectors.jsonl` (110: eleven classes, the unknown one among
//! them, by ten product strings; written by `tools/neuro-research/results93_vectors.py`; SHA-256
//! `51c6f9b8cca10963e5ad111aff993a854a2e43d79bca652da5239e9e08f60b19` when this gate was written). Each has
//! the line, the outcome and the class's count.
//!
//! The lookup is the table's and not in this crate, so each line is read back into the typed facts and
//! written again by [`exposure_text`]: the bytes must be the line's. The count read from the line must be the
//! vector's `automatable`, the outcome [`exposure_meaning`]'s, and the clause's words are read from
//! `exposure93.py`'s source.
use neuro_contract::results::*;
use neuro_contract::Out;
use serde_json::Value;

const VECTORS: &str = include_str!("../../../../docs/research/neuro/data/results93-vectors.jsonl");
const HEAD: &str = "RESULT lookup_exposure H1: ";

fn text(e: &Exposure<'_>) -> String {
    let mut buf = [0u8; 1024];
    let mut out = Out { buf: &mut buf, n: 0 };
    exposure_text(e, &mut out).expect("a table's own values");
    let n = out.n;
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

/// The number that ends at `before` in `s`.
fn num_before(s: &str, before: &str) -> u32 {
    let at = s.find(before).unwrap_or_else(|| panic!("no `{before}` in {s}"));
    let digits: String = s[..at].chars().rev().take_while(char::is_ascii_digit).collect::<Vec<_>>().into_iter().rev().collect();
    digits.parse().unwrap_or_else(|_| panic!("no number before `{before}` in {s}"))
}

fn between<'s>(s: &'s str, a: &str, b: &str) -> &'s str {
    let from = s.find(a).unwrap_or_else(|| panic!("no `{a}`")) + a.len();
    &s[from..from + s[from..].find(b).unwrap_or_else(|| panic!("no `{b}`"))]
}

#[test]
fn every_vector_is_written_again_byte_for_byte() {
    let (mut n, mut with_clause, mut supports) = (0usize, 0usize, 0usize);
    for row in VECTORS.lines().filter(|l| !l.is_empty()) {
        let v: Value = serde_json::from_str(row).expect("a vector");
        let (line, class) = (v["line"].as_str().unwrap(), v["facts"]["class"].as_str().unwrap());
        assert_eq!((v["tool"].as_str(), v["alias"].as_str()), (Some("lookup_exposure"), Some("H1")));
        let body = line.strip_prefix(HEAD).expect("the line's head");
        let want_auto = v["automatable"].as_u64().unwrap() as u32;
        n += 1;
        if class == "unknown" {
            let e = Exposure { class: None, entries: 0, recent: 0, ransomware: 0, top_entry: &[], product_match: &[], automatable: Some(7) };
            assert_eq!(text(&e), body, "an unknown class has no clause, whatever count is given");
            assert_eq!((want_auto, exposure_meaning(&e)), (0, Meaning::None));
            assert_eq!(v["outcome"].as_str(), Some("none"));
            continue;
        }
        assert!(CLASSES.contains(&class), "{class}");
        let top_text = between(body, "; usual entry ", ". Product matches: ");
        let top: Vec<(&str, u32)> = if top_text == "none" { vec![] } else { top_text.split(", ").map(|t| (t.split(' ').next().unwrap(), between(t, "(", ")").parse().unwrap())).collect() };
        let pm_text = between(body, ". Product matches: ", ". Caveat: ");
        let pm: Vec<&str> = if pm_text == "none known" { vec![] } else { pm_text.split(", ").collect() };
        let e = Exposure {
            class: Some(class),
            entries: num_before(body, " known-exploited weaknesses"),
            recent: num_before(body, " added in the last 2 years"),
            ransomware: num_before(body, " used by ransomware"),
            top_entry: &top,
            product_match: &pm,
            automatable: Some(num_before(body, AUTOMATABLE)),
        };
        assert_eq!(e.automatable, Some(want_auto), "the count in the line is the vector's: {row}");
        assert_eq!(text(&e), body, "{row}");
        with_clause += 1;
        // The same facts without the count are the sentence as it was: the clause is the only difference.
        let before = text(&Exposure { automatable: None, ..e });
        assert_eq!(body.replace(&format!(", {want_auto}{AUTOMATABLE}"), ""), before);
        // The outcome did not change: a product match supports, nothing else does, nothing clears.
        let m = exposure_meaning(&e);
        assert_eq!(v["outcome"].as_str(), Some(if m == Meaning::Supports { "supports" } else { "none" }), "{row}");
        assert_eq!(m == Meaning::Supports, !pm.is_empty());
        supports += usize::from(m == Meaning::Supports);
        assert!(body.len() <= 512, "over the harness's result limit ({}): {row}", body.len());
    }
    assert_eq!((n, with_clause, supports), (110, 100, 7), "the counts Neuro gave for the file");
}

/// The clause's words are the reference's.
#[test]
fn the_clause_is_the_references() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../tools/neuro-research/exposure93.py")).expect("the reference");
    assert!(src.contains(&format!("CLAUSE = \", %d{AUTOMATABLE})\"")), "exposure93.py's CLAUSE changed: update neuro_contract::results::AUTOMATABLE with it");
    assert!(src.contains("head = \"used by ransomware)\""), "the place of the clause changed");
}
