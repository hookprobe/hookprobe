// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Drift gate for `neuro_contract::stop`: the stop rule scoped by sign against Neuro's reference
//! (`tools/neuro-research/stop91.py`, gated by doc 91).
//!
//! Every vector of `docs/research/neuro/data/stop91-vectors.jsonl` is reproduced step by step: the cards read
//! (id, kind, aliases), the omitted count, which cards the results explain, and the decision. The vectors are
//! synthetic and written by `stop91_vectors.py` from the reference itself.

use neuro_contract::results::Meaning;
use neuro_contract::stop::*;
use serde_json::Value;
use std::path::Path;

fn repo(path: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").join(path);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn meaning(name: &str) -> Meaning {
    match name {
        "clears" => Meaning::Clears,
        "supports" => Meaning::Supports,
        "none" => Meaning::None,
        other => panic!("a finding this module does not have: {other}"),
    }
}

fn read(context: &str) -> (Vec<(String, Kind, Vec<String>)>, u32) {
    let mut got = Vec::new();
    let rest = cards(context.as_bytes(), |c| {
        let mut a = Vec::new();
        c.aliases(|x| a.push(String::from_utf8(x.to_vec()).unwrap()));
        a.sort();
        a.dedup();
        got.push((String::from_utf8(c.id().to_vec()).unwrap(), c.kind, a));
    })
    .expect("a readable context");
    (got, rest)
}

#[test]
fn every_vector_of_stop91_is_reproduced() {
    let file = repo("docs/research/neuro/data/stop91-vectors.jsonl");
    let (mut n, mut stops, mut mixed, mut open) = (0usize, 0usize, 0usize, 0usize);
    for (i, l) in file.lines().enumerate() {
        let v: Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("vector {}: {e}", i + 1));
        let context = v["context"].as_str().unwrap();
        let (got, rest) = read(context);
        let want: Vec<(String, Kind, Vec<String>)> = v["cards"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let kind = match c["kind"].as_str().unwrap() {
                    "conn" => Kind::Conn,
                    "dns" => Kind::Dns,
                    other => panic!("vector {}: a card kind this module does not have: {other}", i + 1),
                };
                (c["id"].as_str().unwrap().to_string(), kind, c["aliases"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect())
            })
            .collect();
        assert_eq!(got, want, "vector {}: the cards of {context:?}", i + 1);
        assert_eq!(u64::from(rest), v["rest"].as_u64().unwrap(), "vector {}", i + 1);
        let results: Vec<(Tool, String, Meaning)> = v["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (Tool::from_name(r["tool"].as_str().unwrap().as_bytes()).expect("one of the four read tools"), r["alias"].as_str().unwrap().to_string(), meaning(r["finding"].as_str().unwrap())))
            .collect();
        let res: Vec<Res> = results.iter().map(|(tool, alias, meaning)| Res { tool: *tool, alias: alias.as_bytes(), meaning: *meaning }).collect();
        let mut explained = Vec::new();
        cards(context.as_bytes(), |c| {
            if res.iter().any(|r| r.meaning == Meaning::Clears && c.explained_by(r.tool, r.alias)) {
                explained.push(String::from_utf8(c.id().to_vec()).unwrap());
            }
        })
        .unwrap();
        let want_explained: Vec<String> = v["explained"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        assert_eq!(explained, want_explained, "vector {}: {v}", i + 1);
        let stop = scoped_stop(context.as_bytes(), &res);
        assert_eq!(stop, v["stop"].as_bool().unwrap(), "vector {}: {v}", i + 1);
        // The outcome's name follows from the decision and the findings.
        let any_clears = res.iter().any(|r| r.meaning == Meaning::Clears);
        let outcome = if stop { "stopped_cleared" } else if any_clears { "mixed" } else { "open" };
        assert_eq!(outcome, v["outcome"].as_str().unwrap(), "vector {}", i + 1);
        match outcome {
            "stopped_cleared" => stops += 1,
            "mixed" => mixed += 1,
            _ => open += 1,
        }
        n += 1;
    }
    assert_eq!(n, 130, "the vector file changed: read Neuro's note before changing this count");
    assert!(stops > 0 && mixed > 0 && open > 0);
    println!("stop91: {n} vectors reproduced (cards, omitted count, explained cards, decision): {stops} stop, {mixed} mixed, {open} open");
}

#[test]
fn the_reference_still_says_what_this_mirrors() {
    let py = repo("tools/neuro-research/stop91.py");
    for words in [
        "ALIAS = re.compile(r\"\\b([HRD]\\d+)\\b\")",
        "QUOTE = re.compile(r'\"[^\"]*\"')",
        "if re.match(r\"F\\d+\\s\", line):",
        "bare = QUOTE.sub('\"\"', line)",
        "kind = \"dns\" if re.match(r\"F\\d+\\s+\\S+\\s+dns\\s\", bare) else \"conn\"",
        "m = re.match(r\"REST\\s+(\\d+)\", line)",
        "return (tool == \"lookup_reputation\" and alias[0] in \"RD\") or (tool == \"query_flows\" and alias[0] == \"H\")",
        "return (tool == \"query_dns\" and alias[0] == \"H\") or (tool == \"lookup_reputation\" and alias[0] == \"D\")",
        "if \"supports\" in outcomes:",
        "if rest or not cs:",
        "return all(any(explains(t, a, c) for t, a in clr) for c in cs)",
    ] {
        assert!(py.contains(words), "stop91.py no longer has `{words}`: update neuro_contract::stop with it");
    }
}

#[test]
fn the_rule_by_name() {
    let conn = "F1 R1=203.0.113.5->H1=192.168.1.2:22 n=900 fail=100% det=brute_force[T1110,sev3,DROP, framedrop]";
    let beacon = "F2 H1->R2=198.51.100.7:443 n=40 periodic=60s cv=0.01 novel det=beaconing[T1071,sev3,PASS, observe]";
    let r = |tool, alias: &'static str, meaning| Res { tool, alias: alias.as_bytes(), meaning };
    let one = format!("{conn}\nREST 0 more cards omitted");
    let two = format!("{conn}\n{beacon}\nREST 0 more cards omitted");
    // One card, its remote cleared: stop. Two cards, one cleared: go on.
    assert!(scoped_stop(one.as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears)]));
    assert!(!scoped_stop(two.as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears)]));
    assert!(scoped_stop(two.as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears), r(Tool::Reputation, "R2", Meaning::Clears)]));
    // One host on both cards: its flows explain both.
    assert!(scoped_stop(two.as_bytes(), &[r(Tool::Flows, "H1", Meaning::Clears)]));
    // A supporting result anywhere, before or after, and nothing stops.
    assert!(!scoped_stop(two.as_bytes(), &[r(Tool::Reputation, "R2", Meaning::Supports), r(Tool::Flows, "H1", Meaning::Clears)]));
    assert!(!scoped_stop(two.as_bytes(), &[r(Tool::Flows, "H1", Meaning::Clears), r(Tool::Reputation, "R2", Meaning::Supports)]));
    // Cards left out of the context, no card at all, no result, exposure, the wrong tool for the card.
    assert!(!scoped_stop(format!("{conn}\nREST 2 more cards omitted").as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears)]));
    assert!(!scoped_stop(b"REST 0 more cards omitted", &[r(Tool::Reputation, "R1", Meaning::Clears)]));
    assert!(!scoped_stop(one.as_bytes(), &[]));
    assert!(!scoped_stop(one.as_bytes(), &[r(Tool::Exposure, "H1", Meaning::Clears)]));
    assert!(!scoped_stop(one.as_bytes(), &[r(Tool::Dns, "H1", Meaning::Clears)]));
    assert!(!scoped_stop(one.as_bytes(), &[r(Tool::Reputation, "H1", Meaning::Clears)]));
    // An alias is a whole word: R1 is not on a card that has R12, xR1 or R1_.
    for near in ["F1 R12=203.0.113.5->H1 n=1", "F1 xR1=203.0.113.5->H1 n=1", "F1 R1_=203.0.113.5->H1 n=1", "F1 R1a->H1 n=1"] {
        assert!(!scoped_stop(near.as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears)]), "{near}");
    }
    // Quoted text names nothing, also when the network wrote an alias into it; a backslash escapes nothing,
    // so the value ends at the quote after it and R2 stands outside.
    let quoted = "F1 R1=203.0.113.5->H1=192.168.1.2:80 n=5 ua=\"curl R2 D1\" det=signature[T1190,sev2,PASS, observe]";
    assert!(!scoped_stop(quoted.as_bytes(), &[r(Tool::Reputation, "R2", Meaning::Clears)]));
    let (c, _) = read(quoted);
    assert_eq!(c[0].2, ["H1", "R1"]);
    let (c, _) = read("F1 R1->H1 n=5 ua=\"a\\\"R2 b\" x");
    assert_eq!(c[0].2, ["H1", "R1", "R2"]);
    // A quote with no partner hides nothing after it.
    let (c, _) = read("F1 R1->H1 n=5 ua=\"a R3");
    assert_eq!(c[0].2, ["H1", "R1", "R3"]);
    // A DNS card, also when its host is written as a quoted value's neighbour.
    let dns = "F1 H1=192.168.1.9 dns D1=x.example n=300 nxdomain=250/300 qname=\"H7.x.example\" det=dns_dga[T1568,sev2,PASS, observe]";
    let (c, _) = read(dns);
    assert_eq!((c[0].1, c[0].2.clone()), (Kind::Dns, vec!["D1".to_string(), "H1".to_string()]));
    assert!(scoped_stop(dns.as_bytes(), &[r(Tool::Dns, "H1", Meaning::Clears)]));
    assert!(scoped_stop(dns.as_bytes(), &[r(Tool::Reputation, "D1", Meaning::Clears)]));
    assert!(!scoped_stop(dns.as_bytes(), &[r(Tool::Flows, "H1", Meaning::Clears)]));
    assert_eq!(read("F1 H1 dnsx D1 n=1").0[0].1, Kind::Conn);
    assert_eq!(read("F1 H1 x dns D1 n=1").0[0].1, Kind::Conn);
    // Stricter than the reference, on purpose: a non-ASCII byte outside quotes on a card or REST line makes
    // the context unreadable, and an unreadable context never stops. Inside quotes it is nothing.
    let odd = "F1 R1=203.0.113.5->H1 n=1 \u{00e9}";
    assert_eq!(cards(odd.as_bytes(), |_| ()), Err(Unreadable));
    assert!(!scoped_stop(odd.as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears)]));
    let fine = "F1 R1=203.0.113.5->H1 n=1 ua=\"\u{00e9}\u{0663}\"";
    assert!(scoped_stop(fine.as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears)]));
    assert_eq!(cards("REST\u{00a0}3".as_bytes(), |_| ()), Err(Unreadable));
    // A line that is no card and no REST line may hold anything.
    assert!(scoped_stop(format!("{conn}\nRESULT lookup_reputation R1: caf\u{00e9}").as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears)]));
    // The largest omitted count does not wrap to 0.
    assert!(!scoped_stop(format!("{conn}\nREST 4294967296 more").as_bytes(), &[r(Tool::Reputation, "R1", Meaning::Clears)]));
    assert_eq!(Tool::from_name(b"propose_policy"), None);
}
