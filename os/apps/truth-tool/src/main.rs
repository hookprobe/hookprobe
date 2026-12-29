// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! For the build host, never on a device.
//!
//! ```text
//! truth-tool list COMMIT BRAND PLAIN > approved.txt    the approved sentences of BRAND (the folder `brand` at COMMIT) and of the file PLAIN
//! truth-tool check approved.txt < TEXTS                one JSON object a line in, one answer a line out; exit 1 when a text may not go online
//! ```

use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::{env, error::Error, fs, path::Path, process::ExitCode};
use truth::{findings, last_look, list, Approved, Text};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["list", commit, brand, plain] => write_list(commit, Path::new(brand), Path::new(plain)),
        ["check", approved] => check(approved),
        _ => Err("usage: truth-tool list COMMIT BRAND PLAIN | truth-tool check APPROVED < TEXTS".into()),
    };
    match done {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("truth-tool: {e}");
            ExitCode::from(2)
        }
    }
}

fn text(v: &Value, key: &str) -> Result<String, Box<dyn Error>> {
    Ok(v[key].as_str().ok_or_else(|| format!("{key} is missing"))?.to_owned())
}

fn write_list(commit: &str, brand: &Path, plain: &Path) -> Result<bool, Box<dyn Error>> {
    let mut texts = Vec::new();
    for file in fs::read_dir(brand.join("records/claims"))? {
        let file = file?.path();
        if file.extension().is_some_and(|e| e == "json") {
            let claim: Value = serde_json::from_str(&fs::read_to_string(&file)?)?;
            if text(&claim, "state").map_err(|e| format!("{}: {e}", file.display()))? == "approved" {
                texts.push(text(&claim, "claim")?);
            }
        }
    }
    if texts.is_empty() {
        return Err("no approved claim was found".into());
    }
    let rules: Value = serde_json::from_str(&fs::read_to_string(brand.join("rules.json"))?)?;
    for d in rules["descriptions"].as_array().ok_or("rules.json has no descriptions")? {
        texts.push(text(d, "text")?);
    }
    texts.extend(fs::read_to_string(plain)?.lines().filter(|l| !l.starts_with('#')).map(str::to_owned));
    let out = list(commit, texts.iter().map(String::as_str)).map_err(|e| format!("{e:?}"))?;
    std::io::stdout().write_all(out.as_bytes())?;
    Ok(true)
}

fn check(approved: &str) -> Result<bool, Box<dyn Error>> {
    let file = fs::read_to_string(approved)?;
    let approved = Approved::read(&file).map_err(|e| format!("the list of approved sentences: {e:?}"))?;
    let (mut read, mut good) = (0, true);
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(&line)?;
        let get = |key: &str| row[key].as_str();
        let schema = Some(&row["schema_markup"]).filter(|v| !v.is_null()).map(Value::to_string);
        let t = Text {
            address: get("slug").unwrap_or(""),
            title: get("title").unwrap_or(""),
            meta_title: get("meta_title"),
            excerpt: get("excerpt"),
            meta_description: get("meta_description"),
            content: get("content").unwrap_or(""),
            featured_image_alt: get("featured_image_alt"),
            schema_markup: schema.as_deref(),
        };
        let (found, refused) = (findings(&t, &approved), last_look(&t));
        let ok = found.as_ref().is_ok_and(Vec::is_empty) && refused.as_ref().is_ok_and(Vec::is_empty);
        (read, good) = (read + 1, good && ok);
        let found = found.map(|f| f.iter().map(|f| json!([format!("{:?}", f.field), f.sentence])).collect::<Vec<_>>());
        let refused = refused.map(|r| r.iter().map(|r| format!("{r:?}")).collect::<Vec<_>>());
        let unreadable = found.as_ref().err().or(refused.as_ref().err()).map(|e| format!("{e:?}"));
        let answer = json!({ "at": row["at"], "ok": ok, "unreadable": unreadable, "findings": found.unwrap_or_default(), "refused": refused.unwrap_or_default() });
        writeln!(out, "{answer}")?;
    }
    if read == 0 {
        return Err("no text was read".into());
    }
    Ok(good)
}
