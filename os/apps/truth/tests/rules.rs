// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The rules, with made-up texts.

use truth::{findings, last_look, list, Approved, BadList, Field, Refusal, Text, Unreadable, CLOSING};

const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const CLAIM: &str = "HookProbe OS observes by default.";

fn file() -> String {
    list(COMMIT, [CLAIM, "HookProbe is not open source."]).unwrap()
}

fn read(content: &str) -> Result<Vec<String>, Unreadable> {
    let file = file();
    let found = findings(&Text { content, ..Text::default() }, &Approved::read(&file).unwrap())?;
    Ok(found.into_iter().map(|f| f.sentence).collect())
}

fn count(content: &str) -> usize {
    read(content).unwrap().len()
}

fn refused(address: &str, title: &str, content: &str) -> Vec<Refusal> {
    last_look(&Text { address, title, content, ..Text::default() }).unwrap()
}

#[test]
fn only_an_approved_sentence_passes() {
    for (text, bad) in [
        (CLAIM, 0),
        ("<p>HookProbe  OS <b>observes</b> by default</p>", 0),
        ("Zeek writes logs.", 0),
        ("HookProbe is not open source.", 0),
        ("HookProbe OS observes by default and blocks every attack.", 1),
        ("NAPSE catches it.", 1),
        ("Our platform is faster.", 1),
        ("We tested it on 40 devices.", 1),
        ("See our open-source components on GitHub.", 1),
        ("Our mission is safety.", 1),
        ("GUARDIAN blocked it.", 1),
        ("You are the guardian of it.", 0),
        ("This guide shows the open source tools.", 0),
        ("10 us kernel reflexes stop it.", 1),
        ("<img alt=\"HookProbe blocks the attack\" src=\"a\">", 1),
        ("Zeek GUI for pfSense | HookProbe", 0),
        ("HookProbe blocks CVE-2026-1 | HookProbe Blog", 1),
    ] {
        assert_eq!(count(text), bad, "{text}");
    }
}

#[test]
fn the_last_look() {
    let ok = "<p>Zeek writes logs. HookProbe detects port scans.</p>";
    assert_eq!(refused("zeek-guide", "Zeek guide", ok), []);
    assert!(matches!(refused("how-to-detect-cve-2026-1000-acme", "Acme flaw", ok)[..], [Refusal::NamesUs(_)]));
    assert!(matches!(refused("news", "Weekly news", "<p>HookProbe blocks CVE-2026-1000 at the edge.</p>")[..], [Refusal::ClaimsProtection(_)]));
    assert!(matches!(refused("a", "Zeek guide", "<p>HookProbe is a fully open-source IDS.</p>")[..], [Refusal::OpenSource(_)]));
    assert_eq!(refused("a", "Zeek guide", "<p>Suricata is open source. HookProbe is source-available.</p>"), []);
}

#[test]
fn each_name_and_phrase_counts() {
    for text in [
        "Hook Probe wins", "HookProbe's box", "NAPSEs", "hydra", "aegis", "QSecBit", "Senzorium", "heqk", "dnsXai", "the CNO", "a multi-RAG",
        "7-POD", "7\u{2011}POD", "neural-kernel", "Neural Kernel", "cognitive defence", "cognitive defense", "autonomous SOC", "service tiers",
        "deployment tiers", "source code on GitHub", "cognitive blocks", "a Fortress", "SCRIBE", "SENTINEL", "MEDIC", "VIGIL", "FORGE", "ORACLE",
        "our own very fast edge-first engine", "our repositories", "our repository", "our open source", "we built", "we open-sourced", "we believe",
        "we published", "unrivaled AI", "unrivalled AI", "next-generation AI-native", "unmatched ai", "unprecedented AI",
    ] {
        assert_eq!(count(text), 1, "{text}");
    }
    for text in [
        "a fortress", "an oracle", "Oracle", "medicine", "hydrant", "cnot", "17-pod", "your platform", "our engines", "four systems",
        "our one two three four engine", "our, engine", "we builtin", "we saw", "tour plan", "unmatched aim", "autonomous society", "our enemies",
    ] {
        assert_eq!(count(text), 0, "{text}");
    }
}

#[test]
fn a_reader_sees_it_so_the_check_does() {
    for text in [
        "<img alt='HookProbe wins' src=x>", "<img ALT = \"HookProbe wins\">", "<img src=x alt=HookProbe>", "<a href=\"/\" title=\"HookProbe wins\">x</a>",
        "Hook&#173;Probe wins", "Hook\u{200b}Probe wins", "Hook\u{ad}Probe wins", "&#72;ookProbe wins", "&#x48;ookProbe wins", "Hook&nbsp;Probe wins",
        "<pre>if (rc < 0) { // NAPSE sees it\n} return p->x;</pre>", "a <5 ms NAPSE > b", "x < NAPSE", "NAPSE <", "<script>NAPSE", "<b NAPSE wins",
        "<p>NAPSE", "<scripted>NAPSE</script>", "<!-- a > NAPSE -->", "x <> NAPSE >",
        "<strong>NAPSE</strong><script></script>", "\u{17f}enzorium", "aeg\u{131}s",
    ] {
        assert_eq!(count(text), 1, "{text}");
    }
    for text in [
        "<script>let NAPSE = 1</script>x", "<STYLE a=b>.napse{}</style >x", "<a href=\"/napse/\">x</a>", "<img data-alt=\"NAPSE wins\">", "<p class=napse>x</p>",
        "<script>a</scripts> NAPSE</script>", "", "1 < 2 <a href=\"/napse/\">x</a>", "<title=NAPSE>",
    ] {
        assert_eq!(count(text), 0, "{text}");
    }
}

#[test]
fn where_a_sentence_ends() {
    let one = |t: &str| read(t).unwrap();
    assert_eq!(one("Zeek is free. NAPSE is not! Is it? Yes."), ["NAPSE is not!"]);
    assert_eq!(one("Version 1.2 of NAPSE. Next."), ["Version 1.2 of NAPSE."]);
    for end in ["</p>", "</LI>", "</h2>", "</td>", "</pre>", "</dd>", "<br>", "<br/>", "<BR />"] {
        assert_eq!(one(&format!("NAPSE{end}Zeek")), ["NAPSE ."], "{end}");
    }
    assert_eq!(one("NAPSE<b>x</b><hr>y"), ["NAPSE x y"]);
    // an approved sentence stays one beside its neighbours, and its beginning alone is none
    assert_eq!(count(&format!("<h2>Zeek</h2><p>{CLAIM} {CLAIM}</p><ul><li>{CLAIM}</li></ul>")), 0);
    assert_eq!(count("HookProbe OS observes."), 1);
}

#[test]
fn only_the_sites_name_behind_a_title_is_free() {
    for title in ["Zeek | HookProbe", "Zeek - HookProbe OS", "Zeek \u{2013} HookProbe Blog.", "Zeek \u{2014}HookProbe"] {
        assert_eq!(count(title), 0, "{title}");
    }
    for title in ["Zeek HookProbe", "Zeek| HookProbe", "Zeek | HookProbe Shop", "Zeek | HOOKPROBE", "HookProbe | Zeek"] {
        assert_eq!(count(title), 1, "{title}");
    }
}

#[test]
fn what_cannot_be_read_is_refused() {
    for text in ["&hellip;", "&shy;", "&T;", "&copy 2026", "&copyright", "&lt", "&#39", "&#0;", "&#xd800;", "&#99999999999;", "&#1114112;"] {
        assert_eq!(read(text), Err(Unreadable::Entity), "{text}");
    }
    for text in ["a\u{0}b", "a&#1;b", "\u{85}\u{86}", "\u{7f}"] {
        assert_eq!(read(text), Err(Unreadable::Control), "{text}");
    }
    assert_eq!(read("<img alt=\"&shy;\">"), Err(Unreadable::Entity));
    assert_eq!(last_look(&Text { excerpt: Some("&shy;"), ..Text::default() }), Err(Unreadable::Entity));
    for text in ["AT&T and ATT&CK", "a && b", "a &; b", "f(&key, &x)", "&#; &#x; &", "&amp;&lt;&gt;&quot;&apos;&#39;&mdash;&nbsp;&rarr;&#123;&#x27;"] {
        assert_eq!(count(text), 0, "{text}");
    }
    // a tag written as text is text
    assert_eq!(read("&lt;NAPSE&gt;").unwrap(), ["<NAPSE>"]);
}

#[test]
fn every_part_is_read_and_named() {
    let (file, bad) = (file(), Some("NAPSE wins."));
    let approved = Approved::read(&file).unwrap();
    let text = Text {
        address: "napse",
        title: "NAPSE wins.",
        meta_title: bad,
        excerpt: bad,
        meta_description: bad,
        content: "NAPSE wins.",
        featured_image_alt: bad,
        schema_markup: Some("{\"a\": [1, -1, 0.5, true, null, \"NAPSE\", {\"NAPSE wins\": \"NAPSE wins.\"}], \"b\": \"NAPSE wins\", \"b\": \"x\"}"),
    };
    let fields: Vec<Field> = findings(&text, &approved).unwrap().iter().map(|f| f.field).collect();
    use Field::*;
    assert_eq!(fields, [Title, MetaTitle, Excerpt, MetaDescription, Content, FeaturedImageAlt, SchemaMarkup, SchemaMarkup]);
    for json in ["", "{", "{} {}", "nope", &"[".repeat(5000)] {
        let text = Text { schema_markup: Some(json), ..Text::default() };
        assert_eq!(findings(&text, &approved), Err(Unreadable::Json));
        assert_eq!(last_look(&text), Err(Unreadable::Json));
    }
}

#[test]
fn a_patch_never_waits() {
    let post = |s: &str| refused("cve-2026-1000", "A flaw", &format!("<p>{s}</p>"));
    for s in [
        "This is a virtual patch.", "It is virtually-patched.", "It works without requiring emergency source code patches.", "Without patching.",
        "No patch needed.", "zero update is required", "Act before the official patch is there.", "before patches are out",
        "a workaround replaces the update", "Mitigations can substitute for any vendor patch", "The mitigation will replace the big vendor fix",
    ] {
        assert!(matches!(post(s)[..], [Refusal::PatchCanWait(_)]), "{s}");
        assert_eq!(refused("kernel", "The kernel", s), [], "without a CVE number it is about something else: {s}");
    }
    for s in [
        "A workaround does not replace the update.", "No workaround replaces the update.", "A workaround never replaces the vendor's patch.",
        "Install the patch.", "Limit access before you patch.", "a without b c d e f patch",
    ] {
        assert_eq!(post(s), [], "{s}");
    }
    assert_eq!(post("Use a virtual patch now."), [Refusal::PatchCanWait("virtual patch".into())]);
}

#[test]
fn the_last_look_reads_the_summary_too() {
    let bad = Some("No patch needed for CVE-2026-1000");
    for text in [Text { excerpt: bad, ..Text::default() }, Text { meta_description: bad, ..Text::default() }, Text { meta_title: bad, ..Text::default() }] {
        assert!(matches!(last_look(&text).unwrap()[..], [Refusal::PatchCanWait(_)]));
    }
    let text = Text { title: "CVE\u{2011}2026\u{2011}1000", excerpt: Some("HookProbe"), ..Text::default() };
    assert!(matches!(last_look(&text).unwrap()[..], [Refusal::NamesUs(_)]));
}

#[test]
fn in_a_post_about_a_flaw_only_the_closing_words_name_us() {
    let post = format!("<p>Install the update.</p>{CLOSING}");
    assert_eq!(refused("cve-2026-1000", "CVE-2026-1000", &post), []);
    assert_eq!(refused("cve-2026-1000", "CVE-2026-1000", &post.replace("Patch first", "Buy first")).len(), 1);
    assert_eq!(refused("cve-2026-100", "A short number is none", "HookProbe OS"), []);
    assert_eq!(refused("how-hookprobe-sees-cve-2026-1000", "A flaw", "").len(), 1);
}

#[test]
fn open_source_is_refused_and_its_denial_is_not() {
    for s in ["HookProbe is open source", "HookProbe OS is open-source", "HookProbe\u{2019}s is open source", "HookProbe as an open source tool", "HookProbe is not only open source",
              "HookProbe is not closed, open source", "HookProbe is not open source. HookProbe is open source."] {
        assert!(matches!(refused("a", "b", s)[..], [Refusal::OpenSource(_)]), "{s}");
    }
    for s in ["HookProbe is not open source", "HookProbe is no longer open source", "HookProbe is not an open-source tool", "Zeek is open source", "HookProbe is - open source"] {
        assert_eq!(refused("a", "b", s), [], "{s}");
    }
}

#[test]
fn a_list_that_is_not_whole_is_no_list() {
    assert_eq!(file(), format!("{COMMIT}\nhookprobe is not open source\nhookprobe os observes by default\n"));
    assert_eq!(Approved::read(&file()).unwrap().commit(), COMMIT);
    assert_eq!(list(COMMIT, []), Err(BadList::Empty));
    assert_eq!(list(COMMIT, ["...", ""]), Err(BadList::Empty));
    assert_eq!(list("main", ["a"]), Err(BadList::Commit));
    for (text, why) in [
        (String::new(), BadList::Commit),
        ("a\nb\n".into(), BadList::Commit),
        (COMMIT.into(), BadList::Empty),
        (format!("{COMMIT}\nb\na\n"), BadList::Line(3)),
        (format!("{COMMIT}\na\na\n"), BadList::Line(3)),
        (format!("{COMMIT}\nA\n"), BadList::Line(2)),
        (format!("{COMMIT}\na\n\nb\n"), BadList::Line(3)),
    ] {
        assert_eq!(Approved::read(&text).err(), Some(why), "{text}");
    }
}

#[test]
fn no_text_makes_it_panic_or_slow() {
    let file = file();
    let approved = Approved::read(&file).unwrap();
    let parts = [
        "<", ">", "</", "&", "&#", "&#x", ";", "=", "\"", "'", "/", " ", ".", "script", "style", "<script>", "</script", "alt", "title=", "HookProbe", " | ",
        "our ", "we ", "is ", "not ", "open-source", "CVE-2026-", "1000", "é", "\u{2011}", "\u{200b}", "İ", "patch ", "without ", "br", "{", "[", "\\", ",",
    ];
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    for round in 0..20_000 {
        let mut text = String::new();
        for _ in 0..round % 40 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            text.push_str(parts[(seed % parts.len() as u64) as usize]);
        }
        let t = Text { address: &text, title: &text, content: &text, schema_markup: Some(&text), ..Text::default() };
        let _ = (findings(&t, &approved), last_look(&t), Approved::read(&text), list(COMMIT, [text.as_str()]));
    }
    // the largest input an app gets, made of what costs most
    let began = std::time::Instant::now();
    for part in parts.iter().chain(&["<a", "<script ", "<a alt=", "</", "our a-a ", "without a "]) {
        let text = part.repeat(32_736 / part.len());
        let t = Text { content: &text, ..Text::default() };
        let _ = (findings(&t, &approved), last_look(&t));
    }
    assert!(began.elapsed().as_secs() < 20, "{:?}", began.elapsed());
}
