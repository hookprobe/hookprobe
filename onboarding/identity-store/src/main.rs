// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! identity-store keygen KEYFILE     make the connector's key and print its public half, for heqk
//! identity-store run CONFIG         serve
use htp_noise::entropy::EntropySource;
use htp_noise::ResponderStatic;
use identity_store::{db, run, OsEntropy};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::process::ExitCode;

type Res<T> = Result<T, String>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A file with a secret must be readable by its owner only.
fn secret(path: &str) -> Res<String> {
    let at = |e: std::io::Error| format!("{path}: {e}");
    if std::fs::metadata(path).map_err(at)?.permissions().mode() & 0o077 != 0 {
        return Err(format!("{path}: others can read it (chmod 600)"));
    }
    std::fs::read_to_string(path).map_err(at)
}

fn key(seeds: &[[u8; 32]; 3]) -> ResponderStatic {
    ResponderStatic::from_seeds(&seeds[0], &seeds[1], &seeds[2])
}

fn keygen(path: &str) -> Res<()> {
    let mut seeds = [[0; 32]; 3];
    for s in &mut seeds {
        OsEntropy.fill(s).map_err(|_| "no randomness")?;
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("{path}: {e}"))?;
    writeln!(f, "{}\n{}\n{}", hex(&seeds[0]), hex(&seeds[1]), hex(&seeds[2])).and_then(|()| f.sync_all()).map_err(|e| format!("{path}: {e}"))?;
    let public = key(&seeds).public();
    println!("{}{}", hex(&public.x_pk()), hex(public.k_ek_bytes()));
    Ok(())
}

fn start(path: &str) -> Res<()> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut c = BTreeMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (k, v) = line.split_once('=').ok_or(format!("{path}: not a setting: {line}"))?;
        if c.insert(k.trim(), v.trim()).is_some() {
            return Err(format!("{path}: twice: {k}"));
        }
    }
    let mut take = |k: &str| c.remove(k).ok_or(format!("{path}: missing: {k}"));
    let listen = take("listen")?;
    let heqk = unhex32(take("heqk")?).ok_or(format!("{path}: heqk: 64 hex digits"))?;
    let key_file = secret(take("key_file")?)?;
    let seeds = key_file.lines().map(unhex32).collect::<Option<Vec<_>>>().and_then(|v| v.try_into().ok()).ok_or("key file: three lines of 64 hex digits")?;
    let config = db::Config {
        host: take("db_host")?.into(),
        port: take("db_port")?.parse().map_err(|_| "db_port: a number")?,
        user: take("db_user")?.into(),
        password: secret(take("db_password_file")?)?.trim_end_matches('\n').into(),
        ca: take("db_ca").ok().map(Into::into),
    };
    if let Some(k) = c.keys().next() {
        return Err(format!("{path}: unknown: {k}"));
    }
    let listener = std::net::TcpListener::bind(listen).map_err(|e| format!("{listen}: {e}"))?;
    println!("identity-store: ready");
    run(listener, key(&seeds), heqk, move || db::Mysql::new(config.clone()));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keygen", path] => keygen(path),
        ["run", path] => start(path),
        _ => Err("usage: identity-store keygen KEYFILE | run CONFIG".into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("identity-store: {e}");
            ExitCode::FAILURE
        }
    }
}
