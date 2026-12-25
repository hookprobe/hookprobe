// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The notice written beside a packed model (`tok_build::notice`): a release file cannot be packed without
//! naming its base model and carrying the base licence's text; a bench file's notice says it is not for
//! distribution; a release checker accepts only a complete notice for the very file it sits beside.
use tok_build::notice::{check, text, Notice, HEAD};

const APACHE: &str = "                                 Apache License\n                           Version 2.0, January 2004\n\n   TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n\n   1. Definitions.\n   (the rest of the text)\n";

fn base<'a>() -> Notice<'a> {
    Notice {
        file: "explainer-v3.hnx",
        file_sha256: Some([0x11; 32]),
        name_in_a_job: [0x22; 32],
        line: Some("explainer"),
        version: 3,
        weights_licence: "LicenseRef-HookProbe-HRL-1.0",
        source_sha256: [0x33; 32],
        base: Some("Qwen/Qwen3-1.7B@70d244cc"),
        base_licence: Some("Apache-2.0"),
        base_licence_text: Some(APACHE),
        data_notice: None,
    }
}

#[test]
fn a_release_notice_states_everything_and_passes_the_checker() {
    let t = text(&base(), true).expect("a complete notice");
    assert!(t.starts_with(HEAD));
    for line in [
        "File: explainer-v3.hnx",
        &format!("File SHA-256: {}", "11".repeat(32)),
        &format!("Name in a job (signed header digest): {}", "22".repeat(32)),
        "Model line: explainer",
        "Version: 3",
        "Licence of these weights: LicenseRef-HookProbe-HRL-1.0",
        &format!("Packed from (SHA-256 of the GGUF file): {}", "33".repeat(32)),
        "Fine-tuned from: Qwen/Qwen3-1.7B@70d244cc",
        "Licence of the base model: Apache-2.0",
        "----- begin Apache-2.0 -----",
        "----- end Apache-2.0 -----",
    ] {
        assert!(t.lines().any(|l| l == line), "missing line `{line}` in:\n{t}");
    }
    assert!(t.contains("TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION"), "the licence text is inside");
    check(&t, &[0x22; 32]).expect("the checker accepts it");
    // The same notice beside another file is refused.
    assert!(check(&t, &[0x23; 32]).is_err());
    assert!(check("some other text", &[0x22; 32]).is_err());
    println!("{t}");
}

#[test]
fn a_release_file_is_not_packed_without_its_base_and_the_licence_text() {
    let no_base = Notice { base: None, base_licence: None, base_licence_text: None, ..base() };
    assert!(text(&no_base, true).unwrap_err().contains("--base"));
    let no_text = Notice { base_licence_text: None, ..base() };
    assert!(text(&no_text, true).unwrap_err().contains("--base-licence-text"));
    // The wrong text for the licence named is refused.
    let wrong = Notice { base_licence_text: Some("Permission is hereby granted, free of charge, to any person"), ..base() };
    assert!(text(&wrong, true).unwrap_err().contains("does not read as the text of Apache-2.0"));
    // One without the other is refused in any mode.
    let half = Notice { base_licence: None, ..base() };
    assert!(text(&half, false).is_err());
    // A licence that does not ask for its text needs none.
    let cc0 = Notice { base_licence: Some("CC0-1.0"), base_licence_text: None, ..base() };
    check(&text(&cc0, true).expect("no text needed"), &[0x22; 32]).expect("complete");
}

#[test]
fn a_bench_notice_says_it_is_not_for_distribution() {
    for n in [Notice { base: None, base_licence: None, base_licence_text: None, line: None, ..base() }, Notice { base_licence_text: None, ..base() }] {
        let t = text(&n, false).expect("a bench file still gets a notice");
        assert!(t.contains("NOT FOR DISTRIBUTION"), "{t}");
        assert!(check(&t, &[0x22; 32]).is_err(), "a release checker refuses it");
    }
    // A file whose signature is attached later says its hash is not final.
    let t = text(&Notice { file_sha256: None, ..base() }, true).unwrap();
    assert!(t.contains("File SHA-256: not final"));
}

#[test]
fn a_field_cannot_carry_a_second_line() {
    for bad in ["two\nlines", "", "tab\there"] {
        assert!(text(&Notice { base: Some(bad), ..base() }, false).is_err(), "{bad:?}");
        assert!(text(&Notice { file: bad, ..base() }, false).is_err(), "{bad:?}");
    }
    assert!(text(&Notice { weights_licence: &"x".repeat(201), ..base() }, false).is_err());
}

/// The pack command itself, on a tiny model: a bench file gets a notice that says so; a release file without
/// its base is refused and not left on disk; with everything given, the notice beside it passes the checker
/// for the name in a job the tool printed.
#[test]
fn the_pack_command_writes_the_notice_and_keeps_no_release_file_without_one() {
    let dir = std::env::temp_dir().join(format!("hnx-notice-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = |n: &str| dir.join(n).to_str().unwrap().to_string();
    let tokens: Vec<Vec<u8>> = (0..=255u8).map(|b| char::from(b).to_string().into_bytes()).chain([b"<|im_end|>".to_vec()]).collect();
    std::fs::write(p("tiny.gguf"), tok_build::tiny_qwen3_gguf_kq_seeded(&tokens, 4096, 7)).unwrap();
    std::fs::write(p("eval.txt"), "an evaluation report").unwrap();
    std::fs::write(p("apache.txt"), APACHE).unwrap();
    std::fs::write(p("seed.hex"), "77".repeat(32)).unwrap();
    let run = |extra: &[&str], out: &str| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_hnx-lm"));
        c.args(["pack", "--bare", "--ctx", "4096", "--gguf", &p("tiny.gguf"), "--eval", &p("eval.txt"), "--out", &p(out)]).args(extra);
        let o = c.output().expect("hnx-lm runs");
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
    };
    // A bench file.
    let (ok, log) = run(&["--key", &p("seed.hex")], "bench.hnx");
    assert!(ok, "{log}");
    let n = std::fs::read_to_string(p("bench.hnx.NOTICE")).expect("a notice beside the bench file");
    assert!(n.starts_with(HEAD) && n.contains("NOT FOR DISTRIBUTION") && n.contains("File: bench.hnx"), "{n}");
    // A release file (signature attached later) without its base: refused, nothing kept.
    let release = ["--release-detached", "--line", "explainer", "--role", "explainer"];
    let (ok, log) = run(&release, "rel.hnx");
    assert!(!ok && log.contains("--base"), "{log}");
    assert!(!dir.join("rel.hnx").exists() && !dir.join("rel.hnx.NOTICE").exists(), "a refused release file was left on disk");
    // With the base named but no licence text: refused, nothing kept.
    let mut with_base = release.to_vec();
    with_base.extend(["--base", "Qwen/Qwen3-1.7B@70d244cc", "--base-licence", "Apache-2.0"]);
    let (ok, log) = run(&with_base, "rel.hnx");
    assert!(!ok && log.contains("--base-licence-text"), "{log}");
    assert!(!dir.join("rel.hnx").exists());
    // Complete.
    let text = p("apache.txt");
    with_base.extend(["--base-licence-text", &text]);
    let (ok, log) = run(&with_base, "rel.hnx");
    assert!(ok, "{log}");
    let name = log.split("name in a job: ").nth(1).and_then(|s| s.split_whitespace().next()).expect("the tool prints the name in a job");
    let digest: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&name[2 * i..2 * i + 2], 16).unwrap()).collect();
    let n = std::fs::read_to_string(p("rel.hnx.NOTICE")).unwrap();
    check(&n, digest.as_slice().try_into().unwrap()).expect("the release notice is complete and for this file");
    assert!(n.contains("File SHA-256: not final") && n.contains("Model line: explainer"), "{n}");
    // The ceremony's two legs attached (bench keys): the notice then carries the final file's hash.
    let cli = |a: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_hnx-lm")).args(a).output().expect("hnx-lm runs");
        assert!(o.status.success(), "{a:?}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    };
    cli(&["model-keygen", &p("keys")]);
    cli(&["sign-req", "--release", &p("keys"), "--req", &p("rel.hnx.sigreq"), "--ed25519", &p("ed.sig"), "--slhdsa", &p("pq.sig")]);
    cli(&["attach-sig", "--hnx", &p("rel.hnx"), "--ed25519", &p("ed.sig"), "--slhdsa", &p("pq.sig"), "--release-keys", &p("keys")]);
    let n = std::fs::read_to_string(p("rel.hnx.NOTICE")).unwrap();
    let whole: String = {
        use sha2::Digest;
        sha2::Sha256::digest(std::fs::read(p("rel.hnx")).unwrap()).iter().map(|b| format!("{b:02x}")).collect()
    };
    assert!(n.lines().any(|l| l == format!("File SHA-256: {whole}")), "{n}");
    check(&n, digest.as_slice().try_into().unwrap()).expect("still complete");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The data review's text travels in the notice, after the base licence, and stays through the last step.
#[test]
fn the_data_notice_is_carried_after_the_base_licence() {
    let plain = text(&base(), true).unwrap();
    let with = text(&Notice { data_notice: Some("These weights were modified.\nNVD: attribution.\n\n"), ..base() }, true).unwrap();
    assert_eq!(with, format!("{plain}{}", tok_build::notice::data_block("These weights were modified.\nNVD: attribution.")));
    assert!(with.ends_with("NVD: attribution.\n----- end data notice -----\n"));
    assert!(with.find("----- end Apache-2.0 -----").unwrap() < with.find("----- begin data notice -----").unwrap());
    assert!(!plain.contains("data notice"));
    // A text that already stands between the two lines is not given a second pair.
    let framed = "----- begin data notice -----\nThese weights were modified.\nNVD: attribution.\n----- end data notice -----\n";
    assert_eq!(text(&Notice { data_notice: Some(framed), ..base() }, true).unwrap(), with);
}
