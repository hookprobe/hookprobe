// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The notice that travels with a packed model.
//!
//! A model file on a device is not part of the image, so the image's third-party notices
//! (`os/build/licenses/THIRD_PARTY_NOTICES.md`) do not cover it. `hnx-lm pack` writes `FILE.NOTICE` beside the
//! file: what the file is (its name in a job, its line and version, its hash), the licence of the weights,
//! the base model they were fine-tuned from with its licence, and that licence's text when its terms ask for
//! the text to accompany copies. A release file is not written without one.
//!
//! The notice is plain text for a person and for a release checker ([`check`]). It is not signed and adds no
//! trust: the device trusts the header's signature. It exists so that whoever ships the file ships the terms.

/// Licences whose terms ask for the licence text (and for Apache-2.0, any NOTICE) to accompany copies.
pub const TEXT_TRAVELS: [&str; 5] = ["Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "MPL-2.0"];

/// First line of every notice.
pub const HEAD: &str = "HookProbe model notice, version 1";

/// What the hash line says until the signature is attached ([`finalise`]).
pub const NOT_FINAL: &str = "not final (the signature is attached later)";

pub struct Notice<'a> {
    /// File name of the model (no directory).
    pub file: &'a str,
    /// SHA-256 of the whole packed file, or `None` when the file is not final (a detached signature is
    /// attached later and changes the hash).
    pub file_sha256: Option<[u8; 32]>,
    /// The signed header digest: the model's name in a job and a capability.
    pub name_in_a_job: [u8; 32],
    pub line: Option<&'a str>,
    pub version: u32,
    /// SPDX name of the weights' licence, as the signed header carries it.
    pub weights_licence: &'a str,
    /// SHA-256 of the GGUF file the model was packed from.
    pub source_sha256: [u8; 32],
    /// The base model, e.g. `Qwen/Qwen3-1.7B@70d244cc`.
    pub base: Option<&'a str>,
    pub base_licence: Option<&'a str>,
    /// The base licence's full text (and the upstream NOTICE, if it has one).
    pub base_licence_text: Option<&'a str>,
    /// What the data review asks to travel with the file: that the weights were modified, attributions of
    /// the data they were tuned on, disclosures. Put after everything else, between its own two lines.
    pub data_notice: Option<&'a str>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn one_line(what: &str, s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 200 || s.chars().any(|c| c.is_control()) {
        return Err(format!("{what}: one line of 1 to 200 characters"));
    }
    Ok(())
}

/// The text of the right licence, as far as a tool can tell: it must name the licence it is given for.
fn text_names(licence: &str, text: &str) -> bool {
    match licence {
        "Apache-2.0" => text.contains("Apache License") && text.contains("Version 2.0") && text.contains("TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION"),
        "MIT" => text.contains("Permission is hereby granted, free of charge"),
        "BSD-2-Clause" | "BSD-3-Clause" => text.contains("Redistribution and use in source and binary forms"),
        "MPL-2.0" => text.contains("Mozilla Public License Version 2.0"),
        _ => true,
    }
}

/// The notice's text. `release`: the file is a release file, so the base model and its licence must be
/// stated, and the licence text given when the licence asks for it.
pub fn text(n: &Notice<'_>, release: bool) -> Result<String, String> {
    one_line("file name", n.file)?;
    one_line("--licence", n.weights_licence)?;
    for (what, v) in [("--line", n.line), ("--base", n.base), ("--base-licence", n.base_licence)] {
        if let Some(v) = v {
            one_line(what, v)?;
        }
    }
    if n.base.is_some() != n.base_licence.is_some() {
        return Err("--base and --base-licence go together".into());
    }
    if release && n.base.is_none() {
        return Err("a release file needs --base NAME and --base-licence SPDX: the notice must name what the weights were made from".into());
    }
    let mut t = String::new();
    let mut put = |k: &str, v: &str| t.push_str(&format!("{k}: {v}\n"));
    put("File", n.file);
    match n.file_sha256 {
        Some(h) => put("File SHA-256", &hex(&h)),
        None => put("File SHA-256", NOT_FINAL),
    }
    put("Name in a job (signed header digest)", &hex(&n.name_in_a_job));
    put("Model line", n.line.unwrap_or("none (a bench file)"));
    put("Version", &n.version.to_string());
    put("Licence of these weights", n.weights_licence);
    put("Packed from (SHA-256 of the GGUF file)", &hex(&n.source_sha256));
    if let (Some(base), Some(lic)) = (n.base, n.base_licence) {
        put("Fine-tuned from", base);
        put("Licence of the base model", lic);
        let travels = TEXT_TRAVELS.contains(&lic);
        match n.base_licence_text {
            Some(text) => {
                if !text_names(lic, text) {
                    return Err(format!("--base-licence-text does not read as the text of {lic}"));
                }
                t.push_str(&format!("\nThe base model is used under {lic}. Its licence text follows and must stay with this file.\n\n----- begin {lic} -----\n"));
                t.push_str(text.trim_end());
                t.push_str(&format!("\n----- end {lic} -----\n"));
            }
            None if travels && release => return Err(format!("{lic} asks for its text to accompany copies: give --base-licence-text FILE")),
            None if travels => t.push_str(&format!("\nNOT FOR DISTRIBUTION as it is: {lic} asks for its text to accompany copies, and none was given (--base-licence-text).\n")),
            None => {}
        }
    } else {
        t.push_str("\nNOT FOR DISTRIBUTION as it is: the base model and its licence are not stated (--base, --base-licence).\n");
    }
    if let Some(data) = n.data_notice {
        t.push_str(&data_block(data));
    }
    Ok(format!("{HEAD}\n\n{t}"))
}

/// The data notice as it stands in a notice: for `text`, and to add one to a notice that has none yet.
/// A text that already stands between the two lines is taken as it is.
pub fn data_block(data: &str) -> String {
    let data = data.trim();
    if data.starts_with("----- begin data notice -----") && data.ends_with("----- end data notice -----") {
        return format!("\n{data}\n");
    }
    format!("\n----- begin data notice -----\n{data}\n----- end data notice -----\n")
}

/// What a release checker asks of a notice found beside a model file: it is a notice, it is for this file
/// (by the name in a job), and nothing in it says the file is not for distribution.
pub fn check(notice: &str, name_in_a_job: &[u8; 32]) -> Result<(), String> {
    if notice.lines().next() != Some(HEAD) {
        return Err("not a HookProbe model notice".into());
    }
    let want = format!("Name in a job (signed header digest): {}", hex(name_in_a_job));
    if !notice.lines().any(|l| l == want) {
        return Err("the notice is for another model file".into());
    }
    if notice.contains("NOT FOR DISTRIBUTION") {
        return Err("the notice says the file is not for distribution as it is".into());
    }
    if !notice.lines().any(|l| l.starts_with("Fine-tuned from: ")) || !notice.lines().any(|l| l.starts_with("Licence of the base model: ")) {
        return Err("the notice does not name the base model and its licence".into());
    }
    Ok(())
}

/// The notice with the file's hash put in, once the signature is attached and the file is final.
pub fn finalise(notice: &str, file_sha256: &[u8; 32]) -> String {
    notice.replacen(&format!("File SHA-256: {NOT_FINAL}"), &format!("File SHA-256: {}", hex(file_sha256)), 1)
}
