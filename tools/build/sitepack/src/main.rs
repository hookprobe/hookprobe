// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! sitepack pack FOLDER OUT --generation N [--names A,B] [--redirects FILE] [--lines FILE] [--open FILE]   one package, and the 58 bytes to sign
//!                                                                           the first name is the one it is shown under, the others lead there
//!     and a second website in the same package: --other FOLDER --other-names A,B [--other-redirects FILE] [--other-lines FILE]
//! sitepack check PACKAGE FOLDER [NAME]                                       every file of the folder is answered with its own bytes, under this name
//! sitepack both PACKAGE SECOND                                              whether SECOND may stand beside PACKAGE
//! sitepack serve PACKAGE [PORT]                                              the package in a browser, on this computer only
use heqk_site::{answer, HEAD_MAX, OUT};
use sitepack::{open, open_both, pack_two, read_folder, read_redirects, unzip, Items, Other};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

/// A name that no package has. Whoever asks for it here gets the first website.
const NOBODY: &str = "check";

fn value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn words(path: &str) -> Result<String, String> {
    String::from_utf8(read(path)?).map_err(|_| format!("{path}: not text"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// An address as a browser sends it.
fn encoded(path: &str) -> String {
    path.bytes().map(|b| if b.is_ascii_alphanumeric() || b"/-._~!$&'()*+,;=:@".contains(&b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// The pages of one website with its redirects, its names and its header lines. `before` stands in front of each of its words on the command line.
fn website(args: &[String], folder: &str, before: &str) -> Result<(Items, String, String), String> {
    let value = |name: &str| value(args, &format!("--{before}{name}"));
    let mut items = read_folder(Path::new(folder))?;
    if let Some(file) = value("redirects") {
        read_redirects(&mut items, &words(file)?)?;
    }
    let lines = value("lines").map(words).transpose()?.unwrap_or_default().lines().filter(|l| !l.is_empty()).map(|l| format!("{l}\r\n")).collect();
    let names = value("names").unwrap_or_default().split(',').filter(|n| !n.is_empty()).map(|n| format!("{n}\n")).collect();
    Ok((items, names, lines))
}

fn check(package: &[u8], folder: &str, name: &str) -> Result<usize, String> {
    let site = open(package)?;
    if name != NOBODY && !site.is_for(name) {
        return Err(format!("{name}: not in this package"));
    }
    let items = read_folder(Path::new(folder))?;
    for (path, item) in &items {
        let request = format!("GET {} HTTP/1.1\r\nHost: {name}\r\nAccept-Encoding: gzip\r\n\r\n", encoded(path));
        let mut out = [0; OUT];
        let a = answer(&site, request.as_bytes(), &mut out).ok_or(format!("{path}: no answer"))?;
        let head = String::from_utf8_lossy(&out[..a.head]).to_string();
        let body = package[a.from..a.from + a.bytes].to_vec();
        let body = if head.contains("\r\nContent-Encoding: gzip\r\n") { unzip(&body)? } else { body };
        if a.status != 200 || body != item.body || !head.contains(&format!("\r\nContent-Length: {}\r\n", a.bytes)) {
            return Err(format!("{path}: status {}, {} bytes instead of {}", a.status, body.len(), item.body.len()));
        }
    }
    Ok(items.len())
}

fn serve(package: Vec<u8>, port: u16) -> Result<(), String> {
    open(&package)?;
    let package: &'static [u8] = package.leak();
    let door = std::net::TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    println!("http://{}", door.local_addr().map_err(|e| e.to_string())?);
    for visitor in door.incoming().flatten() {
        std::thread::spawn(move || -> std::io::Result<()> {
            let (mut visitor, site) = (visitor, open(package).expect("checked before"));
            visitor.set_read_timeout(Some(Duration::from_secs(20)))?;
            visitor.set_nodelay(true)?; // head and page are two writes: without this the second waits 40 ms
            let (mut input, mut out, mut more) = (Vec::new(), [0; OUT], [0; HEAD_MAX]);
            loop {
                while let Some(a) = answer(&site, &input, &mut out) {
                    visitor.write_all(&out[..a.head])?;
                    visitor.write_all(&package[a.from..a.from + a.bytes])?;
                    if !a.keep {
                        return Ok(());
                    }
                    input.drain(..a.used);
                }
                match visitor.read(&mut more)? {
                    0 => return Ok(()),
                    n => input.extend(&more[..n]),
                }
            }
        });
    }
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["pack", folder, to, ..] => {
            let generation = value(args, "--generation").and_then(|g| g.parse().ok()).ok_or("--generation N is missing")?;
            let (items, names, lines) = website(args, folder, "")?;
            if value(args, "--other").is_none() && args.iter().any(|a| a.starts_with("--other-")) {
                return Err("--other FOLDER is missing".into());
            }
            let other = value(args, "--other").map(|folder| website(args, folder, "other-")).transpose()?;
            let list: String = value(args, "--open").map(words).transpose()?.unwrap_or_default().lines().filter(|l| !l.is_empty()).map(|l| format!("{l}\n")).collect();
            let beside = other.as_ref().map(|(items, names, lines)| Other { names, items, lines });
            let package = pack_two(&names, &items, &lines, &list, beside, generation)?;
            if heqk_site::form::is_half_done(&open(&package)?) {
                return Err("a form needs all three pages: /contact/sent/, /contact/again/ and /contact/later/".into());
            }
            std::fs::write(to, &package).map_err(|e| format!("{to}: {e}"))?;
            println!("{} pages and redirects, {} bytes, generation {generation}\nto sign: {}", open(&package)?.len(), package.len(), hex(&open(&package)?.message()));
        }
        ["check", package, folder] => println!("{} files, each answered with its own bytes", check(&read(package)?, folder, NOBODY)?),
        ["check", package, folder, name] => println!("{} files, each answered with its own bytes under {name}", check(&read(package)?, folder, name)?),
        ["both", package, second] => {
            let (package, second) = (read(package)?, read(second)?);
            println!("{} pages may stand beside it", open_both(&package, &second)?.added().map_or(0, |s| s.len()));
        }
        ["serve", package] => serve(read(package)?, 8080)?,
        ["serve", package, port] => serve(read(package)?, port.parse().map_err(|_| "which port?")?)?,
        _ => return Err("sitepack pack FOLDER OUT --generation N [--names A,B] [--redirects FILE] [--lines FILE] [--open FILE] [--other FOLDER --other-names A,B [--other-redirects FILE] [--other-lines FILE]] | check PACKAGE FOLDER [NAME] | both PACKAGE SECOND | serve PACKAGE [PORT]".into()),
    }
    Ok(())
}

fn main() {
    if let Err(why) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("{why}");
        std::process::exit(1);
    }
}
