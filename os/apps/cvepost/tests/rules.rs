// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The list, the question and the check of the answer. All flaws, products and texts are made up.

use cvepost::{choose, finish, prompt, BadList, Entry, Feed, Recent};
use serde_json::{json, Value};

fn flaw(cve: &str, added: &str) -> Value {
    json!({
        "cveID": cve, "vendorProject": "Acme", "product": "Gate & Co", "vulnerabilityName": "x", "dateAdded": added, "dueDate": "2030-01-20",
        "shortDescription": "Acme Gate 11.25 holds a \"flaw\" {in [its] login.", "requiredAction": "x", "knownRansomwareCampaignUse": "Unknown",
        "notes": "https://acme.example/a?b=1&c=2 ; see https://acme.example/a?b=1&c=2 ; BOD: https://www.cisa.gov/bod-1 ; https://nvd.example/x",
        "cwes": ["CWE-1", "CWE-22"],
    })
}

fn list(flaws: &[Value]) -> String {
    json!({ "title": "x", "count": flaws.len(), "vulnerabilities": flaws }).to_string()
}

fn read(list: &str, since: &str, piece: usize) -> Result<Recent, BadList> {
    let mut feed = Feed::new(since)?;
    for bytes in list.as_bytes().chunks(piece) {
        feed.push(bytes)?;
    }
    feed.end()
}

fn entry(change: impl Fn(&mut Value)) -> Entry {
    let mut v = flaw("CVE-2030-12345", "2030-01-05");
    change(&mut v);
    read(&list(&[v]), "2000-01-01", 100).unwrap().entries.remove(0)
}

/// An answer that is taken, with one field changed.
fn answer(field: &str, value: &str) -> String {
    let mut v = json!({
        "title": "CVE-2030-12345: attackers use a flaw in Acme Gate", "excerpt": "Install the update today.", "content": body(""),
        "seo_title": "CVE-2030-12345: Acme Gate", "seo_description": "What to do today.",
    });
    v[field] = json!(value);
    format!("Here it is:\n```json\n{v}\n```")
}

/// A text of 400 words, and `more` behind it.
fn body(more: &str) -> String {
    format!("<h2>What is wrong</h2><p>Install the <strong>update</strong> to 11.25 now{}.</p>{more}", " word".repeat(390))
}

fn refused(field: &str, value: &str) -> String {
    finish(&entry(|_| ()), &answer(field, value)).expect_err(value).join("; ")
}

#[test]
fn the_list_comes_in_pieces() {
    let all = list(&[flaw("CVE-2030-0002", "2030-01-02"), flaw("cve-2030-0003", "2030-01-03"), flaw("CVE-2030-0001", "2030-01-03"), flaw("CVE-2029-0001", "2029-12-31")]);
    for piece in [1, 7, 4096] {
        let r = read(&all, "2030-01-02", piece).unwrap();
        let got: Vec<&str> = r.entries.iter().map(|e| e.cve.as_str()).collect();
        assert_eq!((got, r.unread), (vec!["CVE-2030-0003", "CVE-2030-0001", "CVE-2030-0002"], 0));
    }
    let e = &read(&all, "2030-01-02", 9).unwrap().entries[0];
    assert_eq!(e.description, "Acme Gate 11.25 holds a \"flaw\" {in [its] login.");
    assert_eq!((e.name().as_ref(), e.due.as_str(), e.ransomware), ("Acme Gate & Co", "2030-01-20", false));
    assert_eq!(e.weaknesses, ["CWE-1", "CWE-22"]);
    assert_eq!(entry(|v| v["product"] = json!("ACME Gate")).name(), "ACME Gate");
}

#[test]
fn a_list_that_is_none() {
    let good = list(&[flaw("CVE-2030-0002", "2030-01-02")]);
    assert_eq!(read(&good[..good.len() - 1], "2030-01-01", 50), Err(BadList::Cut));
    for (text, why) in [("", BadList::Broken), ("{}", BadList::Broken), ("<html>", BadList::Broken), ("}", BadList::Broken), ("{\"a\": [{}]}", BadList::Broken)] {
        assert_eq!(read(text, "2030-01-01", 5), Err(why), "{text}");
    }
    for since in ["", "2030-1-1", "2030-01-0x", "2030/01/01", "2030-01-011"] {
        assert_eq!(read(&good, since, 50), Err(BadList::Day), "{since}");
    }
    let long = |n: usize| {
        let mut v = flaw("CVE-2030-0002", "2030-01-02");
        v["notes"] = json!("");
        let have = v.to_string().len();
        v["notes"] = json!("x".repeat(n - have));
        read(&list(&[v]), "2030-01-01", 5000)
    };
    assert_eq!(long(16 * 1024).map(|r| r.entries.len()), Ok(1));
    assert_eq!(long(16 * 1024 + 1), Err(BadList::Broken));
}

#[test]
fn an_entry_that_cannot_be_read_is_counted() {
    for (field, value) in [
        ("cveID", json!("CVE-2030-123")), ("cveID", json!("CVE-2030-12345678")), ("cveID", json!("CVE-2030-1234 x")), ("cveID", json!("CVE-203-1234")),
        ("dateAdded", json!("5 May")), ("product", json!(" ")), ("shortDescription", Value::Null), ("vendorProject", json!(3)),
    ] {
        let mut bad = flaw("CVE-2030-0001", "2030-01-02");
        bad[field] = value;
        let r = read(&list(&[bad, flaw("CVE-2030-0002", "2030-01-02")]), "2030-01-01", 50).unwrap();
        assert_eq!((r.entries.len(), r.unread), (1, 1), "{field}");
    }
}

#[test]
fn never_twice_about_one_flaw() {
    let r = read(&list(&[flaw("CVE-2030-0002", "2030-01-02"), flaw("CVE-2030-0001", "2030-01-01")]), "2030-01-01", 50).unwrap();
    assert_eq!(choose(&r.entries, |_| false).unwrap().cve, "CVE-2030-0002");
    assert_eq!(choose(&r.entries, |c| c == "CVE-2030-0002").unwrap().cve, "CVE-2030-0001");
    assert!(choose(&r.entries, |_| true).is_none());
}

#[test]
fn the_question() {
    let p = prompt(&entry(|_| ()), None);
    for part in [
        "about CVE-2030-12345 for people who run Acme Gate & Co.", "- Flaw: Acme Gate 11.25 holds", "on 2030-01-05\n", "by 2030-01-20\n",
        "nothing known: do not mention it", "CWE-1, CWE-22\n", "still needed\n\nReturn ONLY valid JSON: {\"title\": \"...\"",
    ] {
        assert!(p.contains(part), "{part}");
    }
    let p = prompt(&entry(|v| { v["knownRansomwareCampaignUse"] = json!("Known"); v["cwes"] = json!([]); }), Some("it is short"));
    for part in ["Known: say so early", "types: not given", "\nYOUR LAST ANSWER WAS REFUSED. Correct this: it is short\nReturn"] {
        assert!(p.contains(part), "{part}");
    }
}

#[test]
fn a_good_answer_becomes_a_post() {
    let e = entry(|v| v["knownRansomwareCampaignUse"] = json!("Known"));
    let p = finish(&e, &answer("title", " Zero\u{2011}day in\u{202f}Acme Gate ")).unwrap();
    assert_eq!(p.title, "CVE-2030-12345: Zero-day in Acme Gate");
    assert_eq!(p.seo_title, "CVE-2030-12345: Acme Gate");
    assert_eq!((p.excerpt.as_str(), p.seo_description.as_str()), ("Install the update today.", "What to do today."));
    assert_eq!(p.address, "cve-2030-12345-acme-gate-co-exploited");
    let facts = "<div class=\"cve-facts\"><ul><li><strong>Status:</strong> Exploited in real attacks, on CISA&#x27;s list since 2030-01-05</li>\
        <li><strong>Product:</strong> Acme Gate &amp; Co</li><li><strong>Fix deadline for US federal agencies:</strong> 2030-01-20</li>\
        <li><strong>Ransomware:</strong> Used in ransomware attacks, according to CISA</li></ul></div>";
    let sources = "<h2>Sources</h2><ul><li><a href=\"https://acme.example/a?b=1&amp;c=2\" rel=\"nofollow noopener\">acme.example</a></li>\
        <li><a href=\"https://nvd.example/x\" rel=\"nofollow noopener\">nvd.example</a></li>\
        <li><a href=\"https://www.cisa.gov/known-exploited-vulnerabilities-catalog\" rel=\"nofollow noopener\">CISA: Known Exploited Vulnerabilities</a></li></ul>";
    assert_eq!(p.content, [facts, &body(""), sources, truth::CLOSING].concat());
}

#[test]
fn what_cisa_writes_is_text_and_not_markup() {
    let e = entry(|v| {
        v["product"] = json!("<b onclick='x'>\"");
        v["dueDate"] = json!("");
        v["notes"] = json!("http://a/1 http://b/2; http:/// http://c/3,http://d/4 \"http://e/5\" xhttp://f/6");
    });
    let c = finish(&e, &answer("excerpt", "Now.")).unwrap().content;
    assert!(c.contains("Acme &lt;b onclick=&#x27;x&#x27;&gt;&quot;</li></ul></div>"), "{c}");
    assert!(!c.contains("Ransomware") && !c.contains("deadline"));
    let hosts: Vec<&str> = c.split("noopener\">").skip(1).map(|s| s.split('<').next().unwrap()).collect();
    assert_eq!(hosts, ["a", "b", "c", "e", "CISA: Known Exploited Vulnerabilities"]);
}

#[test]
fn a_long_name_gives_a_short_address() {
    let p = finish(&entry(|v| v["product"] = json!("a".repeat(59) + " b")), &answer("excerpt", "Now.")).unwrap();
    assert_eq!(p.address, format!("cve-2030-12345-acme-{}", "a".repeat(59)));
    let p = finish(&entry(|v| v["product"] = json!("a".repeat(90))), &answer("excerpt", "Now.")).unwrap();
    assert_eq!(p.address.len(), 80);
}

#[test]
fn answers_that_are_no_answers() {
    let e = entry(|_| ());
    for a in ["", "no", "{\"title\": \"x\"}", "[1]"] {
        assert_eq!(finish(&e, a), Err(vec!["the answer is not the JSON that was asked for".to_string()]));
    }
    for field in ["title", "excerpt", "content", "seo_title", "seo_description"] {
        assert!(refused(field, " ").contains("not the JSON"), "{field}");
    }
}

#[test]
fn what_an_answer_must_not_say() {
    for (text, why) in [
        ("We saw it.", "says \"We\""), ("Is our network safe?", "says \"our network\""), ("OUR SYSTEMS are safe.", "says \"OUR SYSTEMS\""),
        ("NAPSE sees it.", "names us: \"NAPSE\""), ("Virtual patching is enough.", "a patch can wait"),
        ("It is CVE\u{2011}2030\u{2011}99999.", "CVE-2030-99999 is another CVE"), ("See cve-2030-1234.", "CVE-2030-1234 is another CVE"),
        ("Version 1.2 is hit.", "1.2 is not in the facts"), ("Take V7.4.x!", "7.4.x is not in the facts"), ("The score is 9.8.", "9.8 is not in the facts"),
        ("Up to 11.25.1.", "11.25.1 is not in the facts"), ("Bad &foo; code", "character code"),
    ] {
        for field in ["title", "excerpt", "seo_title", "seo_description"] {
            assert!(refused(field, text).contains(why), "{field}: {text}: {}", refused(field, text));
        }
        let r = refused("content", &body(&format!("<p>{text}</p>")));
        assert!(r.contains(why), "{text}: {r}");
    }
    for text in ["The web is wet.", "Ours is not yours.", "Is our door open?", "Update v11.25 (11.25)...", "It has 3 parts, 2030.", "CVE-2030-12345 and cve-2030-12345", "5 &lt; 6 < 7"] {
        assert!(finish(&entry(|_| ()), &answer("content", &body(&format!("<p>{text}</p>")))).is_ok(), "{text}");
    }
    assert!(refused("title", "Acme <b>Gate</b>").contains("holds markup"));
    let many: String = (10..40).map(|n| format!(" {n}.1 {n}.1")).collect();
    assert_eq!(refused("excerpt", &many).matches("not in the facts").count(), 10, "the reasons have to fit into a question");
}

#[test]
fn only_plain_tags() {
    for bad in [
        "<a href=\"x\">x</a>", "<img src=x>", "<svg/onload=x>", "<p onclick=\"x\">x</p>", "<pre>x</pre>", "<P>x</P>", "<p >x</p>", "<!-- x -->", "<p>x",
        "x</p>", "<ul><li>x</ul></li>", "<p>x</h2>", "<p", "<br>", "<?x?>",
    ] {
        assert!(refused("content", &body(bad)).contains("are allowed"), "{bad}");
    }
    let good = "<h3>x</h3><h4>x</h4><ul><li>x</li></ul><ol><li><em>x</em> <b>x</b> <i>x</i></li></ol>";
    assert!(finish(&entry(|_| ()), &answer("content", &body(good))).is_ok());
    // no browser takes this for a tag
    assert!(finish(&entry(|_| ()), &answer("content", &body("<é> <1> < b"))).is_ok());
    assert!(refused("content", &body(&format!("<a{}>", "é".repeat(99)))).contains("are allowed"));
}

#[test]
fn the_length_and_the_fix() {
    let words = |n: usize| format!("<p>Update{}</p>", " word".repeat(n - 1));
    for (n, good) in [(349, false), (350, true), (1100, true), (1101, false)] {
        assert_eq!(finish(&entry(|_| ()), &answer("content", &words(n))).is_ok(), good, "{n}");
    }
    assert!(refused("content", &words(349)).contains("it has 349 words"));
    assert!(refused("content", &words(400).replace("Update", "Pray")).contains("install the fix"));
    for w in ["PATCHES", "upgraded", "fix"] {
        assert!(finish(&entry(|_| ()), &answer("content", &words(400).replace("Update", w))).is_ok(), "{w}");
    }
}
