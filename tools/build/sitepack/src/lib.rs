// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Packs a folder of finished pages into one package for `heqk-site`. The same folder gives the same bytes.
//!
//! `a/index.html` becomes the page `/a/`, every other file keeps its name. Text is stored compressed. What lies under
//! `/_astro/` has its content's sum in its name and may be kept for a year. A second website may go into the same package. It signs nothing.
use heqk_site::{are_lines, are_names, front, is_address, is_list, is_other, is_path, Kind, Served, Site, ENTRY, HEADER, MAGIC, OTHER, TYPES};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

pub struct Item {
    pub kind: Kind,
    pub content_type: u8,
    /// The page, or the address that a redirect leads to.
    pub body: Vec<u8>,
}

pub type Items = BTreeMap<String, Item>;

fn content_type(name: &str) -> Option<u8> {
    let file = name.rsplit('/').next()?;
    let wanted = match file.rsplit_once('.').map_or("", |(_, ending)| ending) {
        "" => "text/plain",
        "html" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "xml" => "application/xml",
        "txt" => "text/plain",
        "md" => "text/markdown",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "webmanifest" => "application/manifest+json",
        "pdf" => "application/pdf",
        _ => return None,
    };
    TYPES.iter().position(|t| t.split(';').next() == Some(wanted)).and_then(|i| u8::try_from(i).ok())
}

fn is_text(content_type: u8) -> bool {
    let t = TYPES[usize::from(content_type)];
    t.starts_with("text/") || t.contains("json") || t.contains("xml")
}

/// The pages of a folder. A link, a hidden file, a type that nobody knows: an error, never a page left out in silence.
pub fn read_folder(root: &Path) -> Result<Items, String> {
    let mut items = Items::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder).map_err(|e| format!("{}: {e}", folder.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let (file, kind) = (entry.path(), entry.file_type().map_err(|e| e.to_string())?);
            let name = file.strip_prefix(root).ok().and_then(Path::to_str).ok_or(format!("{}: its name is not text", file.display()))?;
            if (entry.file_name().to_string_lossy().starts_with('.') && name != ".well-known") || kind.is_symlink() {
                return Err(format!("{name}: a hidden file or a link"));
            }
            if kind.is_dir() {
                folders.push(file);
                continue;
            }
            let path = format!("/{}", name.strip_suffix("index.html").filter(|p| p.is_empty() || p.ends_with('/')).unwrap_or(name));
            let content_type = content_type(name).ok_or(format!("{name}: which type is this?"))?;
            let body = std::fs::read(&file).map_err(|e| format!("{name}: {e}"))?;
            if !is_path(&path) {
                return Err(format!("{name}: not a path"));
            }
            items.insert(path, Item { kind: Kind::Page, content_type, body });
        }
    }
    Ok(items)
}

/// Redirects, one a line: `from to 301` or `from to 302`. `#` starts a remark.
pub fn read_redirects(items: &mut Items, text: &str) -> Result<(), String> {
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let words: Vec<&str> = line.split_whitespace().collect();
        let (from, to, kind) = match words[..] {
            [from, to, "301"] => (from, to, Kind::Moved),
            [from, to, "302"] => (from, to, Kind::Found),
            _ => return Err(format!("not a redirect: {line}")),
        };
        if !is_path(from) || !is_address(to) {
            return Err(format!("not a path or not an address: {line}"));
        }
        if items.insert(from.into(), Item { kind, content_type: 0, body: to.into() }).is_some() {
            return Err(format!("{from} is there already"));
        }
    }
    Ok(())
}

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut z = flate2::GzBuilder::new().mtime(0).operating_system(255).write(Vec::new(), flate2::Compression::best());
    z.write_all(body).expect("into memory");
    z.finish().expect("into memory")
}

pub fn unzip(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut all = Vec::new();
    flate2::read::GzDecoder::new(body).read_to_end(&mut all).map_err(|e| e.to_string())?;
    Ok(all)
}

/// The package. `lines` are header lines for every answer, each ending in CR LF.
pub fn pack(items: &Items, lines: &str, generation: u64) -> Result<Vec<u8>, String> {
    pack_open(items, lines, "", generation)
}

/// The same, with the list of what a second package may bring: lines of `type path`, each ending in LF.
pub fn pack_open(items: &Items, lines: &str, list: &str, generation: u64) -> Result<Vec<u8>, String> {
    pack_for("", items, lines, list, generation)
}

/// The same for a public machine, which shows it under `names` and no other: lines too, each ending in LF.
pub fn pack_for(names: &str, items: &Items, lines: &str, list: &str, generation: u64) -> Result<Vec<u8>, String> {
    pack_two(names, items, lines, list, None, generation)
}

/// A second website in the same package, with names and header lines of its own.
#[derive(Clone, Copy)]
pub struct Other<'a> {
    pub names: &'a str,
    pub items: &'a Items,
    pub lines: &'a str,
}

/// The same with another website beside it.
pub fn pack_two(names: &str, items: &Items, lines: &str, list: &str, other: Option<Other<'_>>, generation: u64) -> Result<Vec<u8>, String> {
    let (other_names, other_lines) = other.map_or(("", ""), |o| (o.names, o.lines));
    if !are_names(names) || !are_names(other_names) || (other.is_some() && other_names.is_empty()) {
        return Err("not the names of a website".into());
    }
    if !are_lines(lines) || !are_lines(other_lines) {
        return Err("a header line that is not allowed".into());
    }
    if other.is_some() && lines.is_empty() != other_lines.is_empty() {
        return Err("one of the two websites has no header lines".into());
    }
    if let Some(path) = items.keys().find(|p| is_other(p)) {
        return Err(format!("{path}: no website can have this address"));
    }
    // in the order of the paths as they stand in the package
    let mut all: BTreeMap<String, (&str, &Item)> = items.iter().map(|(path, item)| (path.clone(), (path.as_str(), item))).collect();
    all.extend(other.iter().flat_map(|o| o.items).map(|(path, item)| (format!("{OTHER}{path}"), (path.as_str(), item))));
    if !is_list(list) {
        return Err("not a list of what a second package may bring".into());
    }
    let small = |n: usize| u32::try_from(n).map(u32::to_le_bytes).map_err(|_| "too large".to_string());
    let (mut entries, mut text, mut pages) = (Vec::new(), [lines, list, names, other_names, other_lines].concat().into_bytes(), Vec::new());
    for (path, (address, item)) in &all {
        let page = item.kind == Kind::Page;
        let packed = if page && is_text(item.content_type) { gzip(&item.body) } else { Vec::new() };
        let zipped = !packed.is_empty() && packed.len() < item.body.len();
        let body = if zipped { &packed } else { &item.body };
        entries.extend(small(text.len())?);
        entries.extend(u16::try_from(path.len()).map_err(|e| e.to_string())?.to_le_bytes());
        text.extend(path.as_bytes());
        let kind = match item.kind { Kind::Page => 0, Kind::Moved => 1, Kind::Found => 2 };
        entries.extend([kind, u8::from(zipped), item.content_type, u8::from(address.starts_with("/_astro/")), 0, 0]);
        let place = if page { &mut pages } else { &mut text };
        entries.extend(small(place.len())?);
        entries.extend(small(body.len())?);
        place.extend(body);
        entries.extend([0; 12]);
        entries.extend(if page { <[u8; 32]>::from(Sha256::digest(body)) } else { [0; 32] });
    }
    let whole = HEADER + entries.len() + text.len() + pages.len();
    let mut package = MAGIC.to_vec();
    package.extend(generation.to_le_bytes());
    package.extend((whole as u64).to_le_bytes());
    package.extend(small(entries.len() / ENTRY)?);
    package.extend(small(text.len())?);
    package.extend(small(lines.len())?);
    package.extend(small(list.len())?);
    package.extend(small(names.len())?);
    package.extend(small(other_names.len())?);
    package.extend(small(other_lines.len())?);
    package.resize(HEADER, 0);
    package.extend(entries);
    package.extend(text);
    package.extend(pages);
    open(&package)?;
    Ok(package)
}

/// The package, checked as heqk checks it.
pub fn open(package: &[u8]) -> Result<Site<'_>, String> {
    let front = front(package).and_then(|n| package.get(..n)).ok_or("not a package")?;
    let site = Site::open(front).map_err(|e| format!("refused: {e:?}"))?;
    if !site.holds(package) {
        return Err("refused: a page is not the one that was packed".into());
    }
    Ok(site)
}

/// A second package beside its signed one, both checked as heqk checks them.
pub fn open_both<'a>(signed: &'a [u8], second: &'a [u8]) -> Result<Served<'a>, String> {
    let mut served = Served::from(open(signed)?);
    let n = front(second).filter(|n| *n <= second.len()).ok_or("the second one is not a package")?;
    served.add(&second[..n]).map_err(|e| format!("the second one is refused: {e:?}"))?;
    if !served.added().is_some_and(|s| s.holds(second)) {
        return Err("refused: a page of the second one is not the one that was packed".into());
    }
    Ok(served)
}
