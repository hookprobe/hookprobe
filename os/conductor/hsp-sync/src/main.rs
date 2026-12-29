// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! hsp-sync: a folder kept on a heqk device's storage service, sealed on this machine.
//!
//! ```text
//! hsp-sync init  --state DIR
//! hsp-sync check --node IP:7654 --key-file F --state DIR [--accept-gone]
//! hsp-sync push  --node IP:7654 --key-file F --state DIR --folder DIR [--chunk-kb K] [--mass N | --accept-mass-change]
//! hsp-sync read  --node IP:7654 --key-file F --state DIR --name FILE --out FILE [--from BYTE] [--len BYTES]
//! hsp-sync snapshot --node … --key-file F --state DIR --number N [--lock-days D]   (N 0 to 31, D at most 30)
//! hsp-sync snapshots | drop-snapshot --number N | restore --number N   (restore: the owner only)
//! hsp-sync pull-snapshot --number N --to NEWDIR [--name FILE]          (files as a snapshot holds them; restores nothing)
//! hsp-sync revoke --fingerprint F [--removed-at-node]                  (the node is asked to remove the device first)
//! hsp-sync bind                                                       (a device enrolled before 2026-12-27 says its number at the node)
//! hsp-sync recover                                                    (the recovery key alone: the node's roster must pass through the point the key signed)
//! hsp-sync recover --roster HEAD                                      (HEAD: a ROSTER line kept with the recovery key; for a household enrolled before the key signed anything)
//! hsp-sync join --roster HEAD                                         (HEAD: the ROSTER line `admit` showed on the enrolled device)
//! hsp-sync carry-checkpoints --key-file F --state DIR [--out FILE]     (no node: what this device saw, signed, as text)
//! hsp-sync take-checkpoints --key-file F --state DIR --file FILE       (no node: take another device's; `check` compares)
//! hsp-sync put-back --number N --name FILE --folder DIR               (one old file back as the newest version)
//! hsp-sync snapshot-files --number N                                   (what a snapshot holds against now; reads no file)
//! hsp-sync verify --number N [--name FILE | --sample N]                (reads a snapshot's files back and checks them)
//! hsp-sync check … [--accept-gone] [--accept-restored]
//! hsp-sync pull  --node IP:7654 --key-file F --state DIR --to DIR
//! hsp-sync verify --node IP:7654 --key-file F --state DIR [--name FILE | --sample N]   (reads back and checks, writes nothing)
//! hsp-sync remove --node IP:7654 --key-file F --state DIR --name FILE
//! hsp-sync usage --node IP:7654 --key-file F --state DIR          (what the node counts for the namespace)
//! hsp-sync limit --node IP:7654 --key-file F --state DIR --mb M   (the owner only; 0: no limit)
//! hsp-sync schedule --node IP:7654 --key-file F --state DIR       (the node's own snapshots: how often, how long)
//! hsp-sync schedule … --every-hours H --keep K --lock-hours L     (the owner only: 6 to 168, 2 to 31, H + 168 to 720)
//!                [--namespace N] [--window BLOCKS] [--wait SECONDS]
//! ```
//!
//! The key file is the one `htp-probe pair` wrote (the device's identity and the node's keys). The state folder
//! holds the namespace key (`init` draws it), the index and the table: see the library.
//!
//! Every command first takes the node's listing into the index. A node on an older disk ends the command there.
//! `FOUND` lines name what the listing showed; `stale` and `gone` are for the owner, and `check --accept-gone`
//! is the owner saying the objects not listed were deleted on purpose. A file of theirs that is still in the
//! folder is stored again by the next `push`: delete it there first if it is to stay removed.
//!
//! `remove` deletes one file's object on the node, by the name it was stored under. A file missing from the
//! folder is never a reason to delete: `push` leaves its object where it is. A file that is there under a new
//! name with the same bytes was renamed, and its object follows (`RENAMED`; `MOVED` where `pull` finds it).
//!
//! `push` stores nothing when `--mass` files (default 100) or more that the node already holds have changed
//! in the folder: it says so and ends with `RESULT attention`. `--accept-mass-change` is the owner saying
//! the change is theirs. The number is a first value, not a measured one.
//!
//! `push` and `pull` do not read a file whose size, date, change time and number are what they were when it was
//! last read, on a disk that records a date set back. Each file is read again after 30 days, at most 16 GiB a run;
//! `--full` reads all. A file whose bytes changed and nothing else did is named and not stored.
//!
//! `push` stores files. Links, pipes and the like are named as `LEFT OUT` and are no reason for `RESULT attention`; a
//! folder that cannot be read is `SKIPPED`, and the rest is stored. Empty folders are not stored.
//!
//! A file is stored with the date it was last changed, which only the members can read, and `pull`, `pull-snapshot` and
//! `put-back` give it back. A new date alone stores nothing. The date it was made, rights, owner and tags are not kept.
//!
//! `usage` prints the blocks the namespace's files take, the blocks only snapshots still hold of what it
//! deleted or replaced, and its limit. `limit` sets the limit for the two together; the node refuses a write
//! past it, and deleting frees room only once no snapshot holds what was deleted. A megabyte here is
//! 1,048,576 bytes, 256 blocks.
//!
//! `pull-snapshot` fetches the files a snapshot holds into a folder of their own: yesterday's version of a
//! file, or one deleted since, without rolling the whole volume back as `restore` does. The folder must be
//! new or empty. Nothing on the node changes. To put an old file back, copy it into the folder you `push`.
//! Any device that reads the namespace can do it; it needs the key the file was stored under.
//! `put-back` does that copy and push for one file, and stops if the file in the folder has changes this
//! device has not stored.
//! `snapshot-files` says which files a snapshot holds and which of them are older than the file now or
//! deleted since, from the listings alone. `verify --number N` reads a snapshot's files back and checks
//! every chunk, writing nothing: the check that a snapshot can bring the files back, before it is needed.
//!
//! `schedule` prints how often the node takes its own snapshot, how many it keeps and for how long each is
//! locked. With the three numbers the owner sets it. The node refuses a lock shorter than the period and seven
//! days, and it cannot be turned off here: whatever is set, the newest snapshot stays locked for a week.
//! Snapshots already taken keep their locks. `check` says once when the schedule was set since this device
//! last looked.
//!
//! `schedule` and `check` also look at what is there: they list the node's own snapshots and say when the
//! newest is older than a period (and a little: an eighth of it, at least two hours), when there is none, or
//! when it is locked for less than the schedule says. That is a node that was off, has lost the time or has
//! stopped; `check` then exits 1 every time. The times are the ones the node wrote and this computer's clock.
//! They also hold each of the node's snapshots to what this device has seen: one dated two hours or more
//! after this device saw a root generation must hold that generation or a newer one. The device keeps the
//! roots it saw, with the time, in the state's `roots` file.
//!
//! Under a limit `push` sends no file whose bytes are more than the room left, and says so.
//!
//! `--chunk-kb` (default 256, a multiple of 4, at most 4,096) is the sealed size of a chunk. A node bounds the
//! chunks of one object (the kernel's bench service: 32), so the largest file is that many chunks. A chunk
//! holds a little less than its sealed size: a 16 MiB file is 33 chunks at `--chunk-kb 512`, and a file the
//! node refuses as too large is reported with its number of chunks.
//!
//! `RESULT ok` and exit code 0 when everything asked for was done; `RESULT attention` and 2 when something
//! was skipped, refused, or waits for the owner; `RESULT failed` and 1 otherwise.
use hsp_client::Finding;
use hsp_link::device::Device;
use hsp_measure::{key_file, OsEntropy, Shell, Udp, WINDOW_MAX};
use hsp_sync::{init, pull, push, remove, Checked, Config};
use htp_noise::entropy::EntropySource;
use htp_noise::ResponderPub;
use std::net::SocketAddr;
use std::path::PathBuf;

fn checked(c: &Checked) {
    for f in &c.findings {
        match f {
            Finding::New { object, generation } => println!("FOUND new: object {object} at generation {generation}, stored by another device"),
            Finding::Newer { object, known, answered } => println!("FOUND newer: object {object} at generation {answered} (this device held {known}), replaced by another device"),
            Finding::Stale { object, known, answered } => println!("FOUND stale: object {object} listed at generation {answered}, and this device holds {known}"),
            Finding::Gone { object, known } => println!("FOUND gone: object {object} is not listed, and this device holds generation {known}"),
        }
    }
    if c.withheld > 0 {
        println!("FOUND checkpoints: the node serves {} member(s)' checkpoints older than this device read them, or not at all: written over, or an older state of its disk. `repair` puts them back", c.withheld);
    }
    if let Some(wrong) = &c.records {
        println!("FOUND key records: {wrong}. Look at `members`; put out a device you do not trust with `revoke`, or in Mission Control; then `repair`, or `restore` a snapshot from before");
    }
    if let Some((seen, answered)) = c.behind {
        println!("FOUND behind: a member signed that it saw root generation {seen}, and the node answers {answered}: an older state of its disk");
    }
    if let Some((s, k)) = &c.schedule_broken {
        kept_said(s, k);
    }
    println!("INDEX {} objects, newest root generation {}", c.objects, c.newest);
}

/// What the listing shows of the node's schedule.
fn kept_said(s: &hsp_sync::Sched, k: &hsp_sync::Kept) {
    match k.newest_age {
        None => println!("FOUND no snapshot: the node says it takes one every {} and lists none of its own. Its clock may not be set (it takes none without the time), or it has only just started", span(s.every)),
        Some(age) if k.late => println!("FOUND late snapshot: the node says it takes one every {}, and its newest is {} old by this computer's clock. The node was off, has lost the time, or is not taking them", span(s.every), span(age)),
        Some(age) => println!("KEPT {} of the node's own snapshots, the newest {} old", k.listed, span(age)),
    }
    if let Some(st) = k.stale {
        println!("FOUND stale snapshot: the node's snapshot {} is dated after this device saw root generation {}, and holds generation {}: an old state under a new date", st.number, st.seen, st.holds);
    }
    if k.lock_short > 0 {
        println!("FOUND short lock: the node's newest snapshot is locked for {} less than the {} its schedule says", span(k.lock_short), span(s.lock));
    }
}

/// A length of time in days and hours.
fn span(seconds: u64) -> String {
    match (seconds / 86_400, seconds % 86_400 / 3600) {
        (0, 0) => format!("{} min", seconds / 60),
        (0, h) => format!("{h} h"),
        (d, 0) => format!("{d} d"),
        (d, h) => format!("{d} d {h} h"),
    }
}

/// A schedule in words.
fn said(s: &hsp_sync::Sched) -> String {
    format!("a snapshot every {}, {} kept, each locked for {}", span(s.every), s.keep, span(s.lock))
}

/// Blocks of 4,096 bytes as megabytes of 1,048,576, with one decimal.
fn mib(blocks: u64) -> String {
    format!("{}.{}", blocks / 256, blocks % 256 * 10 / 256)
}

/// Whether everything asked for was done.
fn main_inner(argv: &[String]) -> Result<bool, String> {
    let Some((command, rest)) = argv.split_first() else { return Err("a command is needed: init, check, push, pull or remove".into()) };
    let (mut node, mut key, mut state, mut folder, mut to, mut name) = (None, None, None, None, None, None);
    let (mut new_device, mut shown): (Option<String>, Option<String>) = (None, None);
    let (mut namespace, mut window, mut chunk_kb, mut wait_s, mut accept_gone) = (1u8, 16u32, 256u64, 20i64, false);
    let (mut from, mut len, mut out): (u64, u64, Option<PathBuf>) = (0, u64::MAX, None);
    let (mut number, mut lock_days, mut accept_restored): (Option<u64>, u64, bool) = (None, 0, false);
    let mut sample: Option<usize> = None;
    let mut file: Option<PathBuf> = None;
    let (mut roster, mut unchecked_roster): (Option<String>, bool) = (None, false);
    let mut removed_at_node = false;
    let mut megabytes: Option<u64> = None;
    let (mut every_hours, mut keep, mut lock_hours): (Option<u64>, Option<u64>, Option<u64>) = (None, None, None);
    let mut mass = hsp_sync::MASS;
    let mut full = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{a} needs a value"));
        let num = |v: String| v.parse::<u64>().map_err(|e| format!("{a}: {e}"));
        match a.as_str() {
            "--node" => node = Some(val()?.parse::<SocketAddr>().map_err(|e| format!("--node: {e}"))?),
            "--key-file" => key = Some(val()?),
            "--state" => state = Some(PathBuf::from(val()?)),
            "--folder" => folder = Some(PathBuf::from(val()?)),
            "--to" => to = Some(PathBuf::from(val()?)),
            "--name" => name = Some(val()?),
            "--device" => new_device = Some(val()?),
            "--fingerprint" => shown = Some(val()?),
            "--namespace" => namespace = u8::try_from(num(val()?)?).map_err(|_| "--namespace is 0 to 255")?,
            "--window" => window = u32::try_from(num(val()?)?).map_err(|_| "--window is too large")?,
            "--chunk-kb" => chunk_kb = num(val()?)?,
            "--wait" => wait_s = num(val()?)? as i64,
            "--from" => from = num(val()?)?,
            "--len" => len = num(val()?)?,
            "--out" => out = Some(PathBuf::from(val()?)),
            "--file" => file = Some(PathBuf::from(val()?)),
            "--roster" => roster = Some(val()?),
            "--unchecked-roster" => unchecked_roster = true,
            "--removed-at-node" => removed_at_node = true,
            "--number" => number = Some(num(val()?)?),
            "--lock-days" => lock_days = num(val()?)?,
            "--mb" => megabytes = Some(num(val()?)?),
            "--every-hours" => every_hours = Some(num(val()?)?),
            "--keep" => keep = Some(num(val()?)?),
            "--lock-hours" => lock_hours = Some(num(val()?)?),
            "--accept-restored" => accept_restored = true,
            "--mass" => mass = num(val()?)? as usize,
            "--accept-mass-change" => mass = 0,
            "--sample" => sample = Some(num(val()?)? as usize),
            "--accept-gone" => accept_gone = true,
            "--full" => full = true,
            _ => return Err(format!("unknown argument {a}")),
        }
    }
    let state = state.ok_or("--state DIR is needed")?;
    let mut entropy = OsEntropy::open()?;
    entropy.health_check().map_err(|_| "the operating system's random numbers failed")?;
    if command == "init" || command == "request" {
        hsp_sync::files::folders(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    }
    // One program at a time. A folder that is not there is for the command to say.
    let _held = hsp_sync::files::hold(&state)?;
    if command == "init" {
        init(&state, &mut entropy)?;
        println!("KEY drawn in {}: keep a copy; without it nothing that is stored opens", state.join("key").display());
        return Ok(true);
    }
    if command == "request" {
        let (keys, fingerprint) = hsp_sync::members::request(&state, &mut entropy)?;
        println!("DEVICE {keys}");
        println!("FINGERPRINT {fingerprint}");
        println!("On an enrolled device: hsp-sync admit --device <the DEVICE line> --fingerprint <the FINGERPRINT, read from this screen>");
        return Ok(true);
    }
    if chunk_kb == 0 || chunk_kb % 4 != 0 || chunk_kb > 4096 || window == 0 || window > WINDOW_MAX {
        return Err(format!("--chunk-kb is a multiple of 4 up to 4096, and --window is 1 to {WINDOW_MAX} blocks"));
    }
    let (seed, x, ek) = key_file(&key.ok_or("--key-file F is needed")?)?;
    // Two commands ask no node: what one device signs is carried to another by hand.
    if command == "carry-checkpoints" || command == "take-checkpoints" {
        let cfg = Config { state: &state, namespace, node: x, chunk_blocks: (chunk_kb / 4) as u32, window, mass, full };
        if command == "carry-checkpoints" {
            let c = hsp_sync::members::carry(&cfg)?;
            match &out {
                Some(path) => std::fs::write(path, &c.text).map_err(|e| format!("{}: {e}", path.display()))?,
                None => print!("{}", c.text),
            }
            eprintln!("CARRY: this device signs that it saw root generation {}; checkpoints of {} members. No key and nothing of any file is in it. Hand it to another device by a way the node does not see, and run `take-checkpoints --file` there", c.newest, c.members);
            return Ok(true);
        }
        let path = file.ok_or("--file F is needed: what `carry-checkpoints` wrote on another device")?;
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let t = hsp_sync::members::take_carried(&cfg, &text)?;
        println!("TOOK {} checkpoints ({} told nothing new, {} refused). A member signed root generation {}; this device has seen {}", t.taken, t.known, t.refused, t.signed, t.seen);
        if t.signed > t.seen {
            println!("A member saw a newer state than this device has. Run `check`: if the node answers less than {}, it is on an older state of its disk", t.signed);
        }
        return Ok(t.refused == 0);
    }
    let node = node.ok_or("--node IP:PORT is needed")?;
    let pair = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed));
    let keys = ResponderPub::from_provisioned(x, &ek).ok_or("the key file's node keys do not decode")?;
    let cfg = Config { state: &state, namespace, node: x, chunk_blocks: (chunk_kb / 4) as u32, window, mass, full };
    let mut link = Udp::open(node)?;
    let mut device = Device::new(&pair, &keys);
    let mut session_entropy = OsEntropy::open()?;
    let mut shell = Shell::new(&mut device, &mut link, &mut session_entropy, 120_000);
    shell.connect(wait_s * 1000)?;
    match command.as_str() {
        "check" => {
            let c = hsp_sync::check_with(&mut shell, &cfg, accept_gone, accept_restored)?;
            checked(&c);
            if accept_gone {
                println!("A file that was removed on the node and is still in this device's folder is stored again by the next `push`. If it is to stay removed, delete it from the folder first");
            }
            if let Some((now, before)) = &c.schedule_changed {
                println!("FOUND schedule: the node's snapshot schedule was set since this device last looked. Now: {}{}", said(now), before.map_or(String::new(), |b| format!(". Before: {}", said(&b))));
                println!("If you did not set it, a device with the owner's right did. Snapshots already taken keep their locks");
            }
            Ok(c.open() == 0 && c.schedule_changed.is_none())
        }
        "push" => {
            let p = push(&mut shell, &cfg, &folder.ok_or("--folder DIR is needed")?, &mut entropy)?;
            checked(&p.checked);
            if p.held_back > 0 {
                println!("HELD BACK: {} files the node holds have changed in the folder, which is {mass} or more. Nothing was stored, new files included", p.held_back);
                println!("If a program rewrote the folder and you did not, the node still has the files as they were: `pull --to` another folder. If the change is yours, run push again with --accept-mass-change");
                return Ok(false);
            }
            for (name, object, generation, bytes) in &p.stored {
                println!("STORED {name}: object {object}, generation {generation}, {bytes} bytes");
            }
            for (old, name) in &p.renamed {
                println!("RENAMED {old} is {name} now");
            }
            for (name, reason) in &p.skipped {
                println!("SKIPPED {name}: {reason}");
            }
            for (name, reason) in p.left_out.iter().take(20) {
                println!("LEFT OUT {name}: {reason}");
            }
            if p.left_out.len() > 20 {
                println!("LEFT OUT and {} more", p.left_out.len() - 20);
            }
            if p.unread > 0 {
                println!("NOT READ {} files whose size, dates and number are as they were when they were last read, at most {} days ago. `--full` reads them all", p.unread, p.oldest.unwrap_or(0));
            }
            println!("PUSH {} stored ({} taken up again), {} as they were, {} skipped, {} left out", p.stored.len(), p.resumed, p.same, p.skipped.len(), p.left_out.len());
            Ok(p.skipped.is_empty() && p.checked.open() == 0)
        }
        "pull" => {
            let p = pull(&mut shell, &cfg, &to.ok_or("--to DIR is needed")?)?;
            checked(&p.checked);
            for (name, object, generation, bytes) in &p.files {
                println!("WROTE {name}: object {object}, generation {generation}, {bytes} bytes");
            }
            for (old, name) in &p.moved {
                println!("MOVED {old} is {name} now");
            }
            for (object, reason) in &p.refused {
                println!("REFUSED object {object}: {reason}");
            }
            for name in &p.undated {
                println!("NO DATE {name}: written whole, and this disk did not take the date it was stored with");
            }
            println!("PULL {} written ({} taken up again), {} already there, {} refused", p.files.len(), p.resumed, p.same, p.refused.len());
            Ok(p.refused.is_empty() && p.checked.open() == 0)
        }
        "pull-snapshot" => {
            let number = u8::try_from(number.ok_or("--number N is needed")?).map_err(|_| "--number is 0 to 63")?;
            let p = hsp_sync::pull_snapshot(&mut shell, &cfg, number, &to.ok_or("--to DIR is needed (a new or empty folder)")?, name.as_deref())?;
            for (name, object, generation, bytes) in &p.files {
                println!("WROTE {name}: object {object}, generation {generation}, {bytes} bytes, as snapshot {number} holds it");
            }
            for (object, reason) in &p.refused {
                println!("REFUSED object {object}: {reason}");
            }
            for name in &p.undated {
                println!("NO DATE {name}: written whole, and this disk did not take the date it was stored with");
            }
            println!("PULL-SNAPSHOT {} written, {} refused. Nothing was restored: the volume is as it was", p.files.len(), p.refused.len());
            Ok(p.refused.is_empty())
        }
        "snapshot" | "drop-snapshot" | "restore" => {
            let number = u8::try_from(number.ok_or("--number N is needed")?).map_err(|_| "--number is 0 to 63")?;
            match command.as_str() {
                "snapshot" => {
                    let generation = hsp_sync::snapshot(&mut shell, &cfg, number, lock_days)?;
                    println!("SNAPSHOT {number}: the volume at root generation {generation}{}", if lock_days > 0 { format!(", locked for {lock_days} days; the lock cannot be taken back") } else { String::new() });
                }
                "drop-snapshot" => println!("DELETED snapshot {number}: gone in root generation {}", hsp_sync::drop_snapshot(&mut shell, &cfg, number)?),
                _ => {
                    let r = hsp_sync::restore(&mut shell, &cfg, number, &mut entropy)?;
                    println!("RESTORED snapshot {number}: root generation {}; {} objects are an older version again, {} are gone{}", r.root, r.older, r.gone, if r.repaired { "; the key records were put back from this device's copies" } else { "" });
                    println!("Every other device refuses the restored files until `check --accept-restored` is run on it. `pull` fetches them here");
                }
            }
            Ok(true)
        }
        "snapshots" => {
            let all = hsp_sync::snapshots(&mut shell, &cfg)?;
            for s in &all {
                println!("SNAPSHOT {}{}: root generation {}, {}", s.number, if s.number >= 32 { " (the node's own)" } else { "" }, s.generation, if s.lock_until == 0 { "not locked".to_string() } else { format!("locked until {} (seconds since 1970)", s.lock_until) });
            }
            println!("SNAPSHOTS {}", all.len());
            Ok(true)
        }
        "schedule" => {
            match (every_hours, keep, lock_hours) {
                (None, None, None) => {}
                (Some(e), Some(k), Some(l)) => {
                    let (every, lock) = (e.checked_mul(3600).ok_or("--every-hours is too large")?, l.checked_mul(3600).ok_or("--lock-hours is too large")?);
                    let root = hsp_sync::set_schedule(&mut shell, &cfg, every, k, lock)?;
                    println!("SET from root generation {root}. Snapshots already taken keep their locks");
                }
                _ => return Err("to set the schedule give all three: --every-hours H --keep K --lock-hours L".into()),
            }
            let Some(s) = hsp_sync::schedule(&mut shell, &cfg)? else {
                println!("SCHEDULE none: the node takes no snapshots of its own, or does not say");
                return Ok(false);
            };
            println!("SCHEDULE {}", said(&s));
            match s.set {
                Some((at, changes)) => println!("SET BY THE OWNER at {at} (seconds since 1970), {changes} time(s) in all"),
                None => println!("THE NODE'S OWN: the owner has set none"),
            }
            if s.skipped {
                println!("SKIPPED: the last period went without a snapshot, because locked snapshots hold every number. It takes one again when the oldest lock runs out");
            }
            // What the listing shows of it: the schedule above is the node's word.
            let Some((_, kept)) = hsp_sync::schedule_kept(&mut shell, &cfg)? else { return Ok(false) };
            kept_said(&s, &kept);
            Ok(!s.skipped && !kept.open())
        }
        "usage" => {
            let u = hsp_sync::usage(&mut shell, &cfg)?;
            println!("VOLUME {} of {} MiB in use, every namespace and snapshot counted", mib(u.volume_used), mib(u.volume));
            let Some((live, held)) = u.counted else {
                println!("NAMESPACE {namespace}: the node does not count it, and enforces no limit");
                return Ok(true);
            };
            println!("NAMESPACE {namespace}: {} MiB in files ({live} blocks), {} MiB held only by snapshots ({held} blocks; right or too high until the node next walks the volume)", mib(live), mib(held));
            if u.limit == 0 {
                println!("LIMIT none");
                return Ok(true);
            }
            let left = u.limit.saturating_sub(live.saturating_add(held));
            println!("LIMIT {} MiB ({} blocks), {} MiB left. An upload not yet committed counts too", mib(u.limit), u.limit, mib(left));
            // At the limit the next write is refused: that is for the owner to see.
            Ok(left > 0)
        }
        "limit" => {
            let megabytes = megabytes.ok_or("--mb M is needed (0: no limit)")?;
            let blocks = megabytes.checked_mul(256).ok_or("--mb is too large")?;
            let root = hsp_sync::set_limit(&mut shell, &cfg, blocks)?;
            if blocks == 0 {
                println!("LIMIT none for namespace {namespace}, from root generation {root}");
            } else {
                println!("LIMIT {megabytes} MiB ({blocks} blocks) for namespace {namespace}, from root generation {root}. Nothing is deleted: a namespace above it takes no new write until it is below");
            }
            Ok(true)
        }
        "read" => {
            let name = name.ok_or("--name FILE is needed")?;
            let out = out.ok_or("--out FILE is needed")?;
            let p = hsp_sync::read(&mut shell, &cfg, &name, from, len)?;
            std::fs::write(&out, &p.bytes).map_err(|e| format!("{}: {e}", out.display()))?;
            println!("READ {name}: {} bytes from byte {from} of {}, object {}, generation {}; {} of {} chunks fetched. A part, not checked as a whole file", p.bytes.len(), p.len, p.object, p.generation, p.fetched, p.chunks);
            Ok(true)
        }
        "put-back" => {
            let number = u8::try_from(number.ok_or("--number N is needed")?).map_err(|_| "--number is 0 to 63")?;
            let name = name.ok_or("--name FILE is needed")?;
            let p = hsp_sync::put_back(&mut shell, &cfg, number, &name, &folder.ok_or("--folder DIR is needed")?, &mut entropy)?;
            if p.same {
                println!("PUT-BACK {name}: the folder already holds the bytes snapshot {number} does ({} bytes). Nothing was written or stored", p.from.3);
                return Ok(true);
            }
            println!("WROTE {name}: {} bytes, as snapshot {number} holds it (object {}, generation {})", p.from.3, p.from.1, p.from.2);
            let p = p.pushed;
            checked(&p.checked);
            if p.held_back > 0 {
                println!("HELD BACK: the file is in the folder and NOT on the node. {} files the node holds have changed in the folder, which is {mass} or more: see `push`", p.held_back);
                return Ok(false);
            }
            for (name, object, generation, bytes) in &p.stored {
                println!("STORED {name}: object {object}, generation {generation}, {bytes} bytes");
            }
            for (name, reason) in &p.skipped {
                println!("SKIPPED {name}: {reason}");
            }
            let back = p.stored.iter().any(|f| f.0 == name);
            println!("PUT-BACK {name}: {}. The volume was not restored; {} other files of the folder were stored with it", if back { "the node holds the old bytes as its newest version" } else { "NOT stored" }, p.stored.len() - usize::from(back));
            Ok(back && p.skipped.is_empty() && p.checked.open() == 0)
        }
        "snapshot-files" => {
            let number = u8::try_from(number.ok_or("--number N is needed")?).map_err(|_| "--number is 0 to 63")?;
            let f = hsp_sync::snapshot_files(&mut shell, &cfg, number)?;
            let (mut older, mut deleted) = (0, 0);
            for h in &f.files {
                let since = match h.since {
                    hsp_sync::Since::Same => "the same now",
                    hsp_sync::Since::Changed => {
                        older += 1;
                        "OLDER than the file now"
                    }
                    hsp_sync::Since::Deleted => {
                        deleted += 1;
                        "DELETED since"
                    }
                };
                println!("HELD {}: {} bytes, object {}, generation {}, {since}", h.name, h.bytes, h.object, h.generation);
            }
            for (object, reason) in &f.refused {
                println!("REFUSED object {object}: {reason}");
            }
            println!("SNAPSHOT {number} holds {} files: {older} in an older version, {deleted} deleted since, {} the same now; {} files on the node now are not in it; {} not opened. `pull-snapshot --number {number} --to NEWDIR [--name FILE]` fetches them", f.files.len(), f.files.len() - older - deleted, f.newer, f.refused.len());
            Ok(f.refused.is_empty())
        }
        "verify" if number.is_some() => {
            let number = u8::try_from(number.ok_or("--number N is needed")?).map_err(|_| "--number is 0 to 63")?;
            let v = hsp_sync::verify_snapshot(&mut shell, &cfg, number, name.as_deref(), sample.map(|n| (n, &mut entropy as &mut dyn EntropySource)))?;
            for (object, reason) in &v.refused {
                println!("REFUSED object {object}: {reason}");
            }
            println!("VERIFY snapshot {number}: {} whole of {} files{} ({} bytes), {} refused. Nothing was written, nothing was restored", v.files.len(), v.of, if sample.is_some() && name.is_none() { ", a sample: the others were not read" } else { "" }, v.bytes, v.refused.len());
            Ok(v.refused.is_empty())
        }
        "verify" => {
            let v = hsp_sync::verify(&mut shell, &cfg, name.as_deref(), sample.map(|n| (n, &mut entropy as &mut dyn EntropySource)))?;
            checked(&v.checked);
            for (object, reason) in &v.refused {
                println!("REFUSED object {object}: {reason}");
            }
            for name in &v.differs {
                println!("DIFFERS {name}: whole on the node, and not the bytes this device stored or fetched at that generation");
            }
            println!("VERIFY {} whole of {} objects{} ({} bytes; {} the bytes this device knows), {} differ, {} refused. Nothing was written", v.whole.len(), v.of, if sample.is_some() && name.is_none() { ", a sample: the others were not looked at" } else { "" }, v.bytes, v.matched, v.differs.len(), v.refused.len());
            Ok(v.refused.is_empty() && v.differs.is_empty() && v.checked.open() == 0)
        }
        "remove" => {
            let name = name.ok_or("--name FILE is needed")?;
            let (object, generation) = remove(&mut shell, &cfg, &name)?;
            println!("REMOVED {name}: object {object}, generation {generation}");
            Ok(true)
        }
        "enrol" => {
            let e = hsp_sync::members::enrol(&mut shell, &cfg, &mut entropy)?;
            println!("ENROLLED this device: {}", e.fingerprint);
            println!("RECOVERY KEY, shown this once. Write it down and keep it away from this device:");
            println!("{}", e.recovery);
            println!("`recover` on a new device asks for this key and nothing else: the key has signed where this household's list of devices stands, and the node keeps that record");
            Ok(true)
        }
        "admit" => {
            let devices = hsp_sync::members::admit(&mut shell, &cfg, &new_device.ok_or("--device KEYS is needed")?, &shown.ok_or("--fingerprint F is needed: read it from the new device")?, &mut entropy)?;
            println!("ADMITTED: the roster has {devices} devices");
            if let Some(head) = hsp_sync::members::roster_head(&state) {
                println!("ROSTER {head}");
                println!("On the new device: hsp-sync join --roster <the ROSTER line, carried by you and not by the node>");
            }
            Ok(true)
        }
        "members" => {
            let mut unlinked = 0;
            for m in hsp_sync::members::list(&mut shell, &cfg)? {
                let saw = m.saw.map_or(String::new(), |root| format!(", signed root generation {root}"));
                let at_node = match (m.recovery, m.at_node, m.this_device) {
                    (true, ..) => String::new(),
                    (_, Some(n), _) => format!(", at the node {n:016x}"),
                    (_, None, true) => ", NO LINK to the node: run `hsp-sync bind` here".to_string(),
                    (_, None, false) => ", NO LINK to the node: run `hsp-sync bind` on it".to_string(),
                };
                unlinked += usize::from(!m.recovery && m.at_node.is_none());
                println!("MEMBER {}{}{}{saw}{at_node}", m.fingerprint, if m.recovery { " (the recovery key)" } else { "" }, if m.this_device { " (this device)" } else { "" });
            }
            if unlinked > 0 {
                println!("{unlinked} device(s) have no link to the node. Revoking one of them cannot ask the node to remove it: you would have to remove it in Mission Control first. A link is made by `bind` on the device itself, while you still have it.");
            }
            if let Some(head) = hsp_sync::members::roster_head(&state) {
                println!("ROSTER {head}   (for `join --roster` on a new device)");
            }
            Ok(true)
        }
        "revoke" => {
            use hsp_sync::members::AtNode;
            let shown = shown.ok_or("--fingerprint F is needed: `hsp-sync members` lists them")?;
            // The node first: once the device has no session it cannot write over the key records while
            // the roster and the new key are stored (operator, 2026-12-27; `revoked-device-access.md`).
            let at = if removed_at_node { None } else { Some(hsp_sync::members::remove_at_node(&mut shell, &cfg, &shown)?) };
            match at {
                None => println!("AT THE NODE: you say the device is removed there already"),
                Some(AtNode::Removed(n)) => println!("REMOVED AT THE NODE: device {n:016x} has no session and the node has forgotten its key"),
                Some(AtNode::Gone(n)) => println!("AT THE NODE: device {n:016x} was removed before"),
                Some(why) => {
                    println!(
                        "NOT REMOVED AT THE NODE: {}",
                        match why {
                            AtNode::NoLink => "this device does not know which of the node's devices that is (it never said, or what it said cannot be trusted)",
                            AtNode::Unsupported => "this node does not take the request from a device",
                            _ => "the node does not give this device the owner's right",
                        }
                    );
                    println!("While it has a session, a revoked device can write over the key records and keep reading a device that was away.");
                    println!("Remove it in Mission Control now (Devices, remove). Then type yes and press Enter to revoke it here; anything else stops, and nothing is revoked:");
                    let mut typed = String::new();
                    std::io::stdin().read_line(&mut typed).map_err(|e| format!("the answer is not read: {e}"))?;
                    if !typed.trim().eq_ignore_ascii_case("yes") {
                        return Err("stopped: nothing was revoked. Run it again when the device is removed at the node, or with --removed-at-node".into());
                    }
                }
            }
            let (devices, epoch) = hsp_sync::members::revoke(&mut shell, &cfg, &shown, &mut entropy)?;
            println!("REVOKED: the roster has {devices} devices, and new files are sealed under the key of epoch {epoch}");
            println!("The device keeps what it already read.");
            println!("A device that has not run since can still be served the roster as it was by a node that is not honest. To rule that out, run `carry-checkpoints` here and `take-checkpoints` on each other device: it then refuses a roster without this revocation.");
            Ok(true)
        }
        "bind" => {
            match hsp_sync::members::bind(&mut shell, &cfg)? {
                Some(n) => println!("BOUND: the node knows this device as {n:016x}, and the other devices can now have it removed there when they revoke it"),
                None => println!("NOT BOUND: this node does not say which number it knows a device by"),
            }
            Ok(true)
        }
        "new-recovery" => {
            let (text, epoch) = hsp_sync::members::new_recovery(&mut shell, &cfg, &mut entropy)?;
            println!("NEW RECOVERY KEY, shown this once. The old one reads nothing stored from epoch {epoch} on:");
            println!("{text}");
            println!("`recover` on a new device asks for this key and nothing else: the key has signed where this household's list of devices stands, and the node keeps that record");
            Ok(true)
        }
        "repair" => {
            let (roster, given) = hsp_sync::members::repair(&mut shell, &cfg, &mut entropy)?;
            println!("REPAIRED roster {}, links made again, the newest key wrapped to {given} members", if roster { "put back from this device's copy" } else { "was good" });
            Ok(true)
        }
        "recover" => {
            // Read from the terminal, not from the command line: the command line stays in the shell's history.
            println!("Type the recovery key and press Enter:");
            let mut typed = String::new();
            std::io::stdin().read_line(&mut typed).map_err(|e| format!("the recovery key is not read: {e}"))?;
            let (devices, epochs) = match (&roster, unchecked_roster) {
                (Some(head), _) => hsp_sync::members::recover_checked(&mut shell, &cfg, typed.trim(), head, &mut entropy)?,
                (None, true) => hsp_sync::members::recover(&mut shell, &cfg, typed.trim(), &mut entropy)?,
                (None, false) => hsp_sync::members::recover_signed(&mut shell, &cfg, typed.trim(), &mut entropy)?,
            };
            println!("RECOVERED: this device holds the keys of {epochs} epochs. The roster has {devices} devices{}", match (&roster, unchecked_roster) {
                (Some(_), _) => ", and it is the one the ROSTER line names",
                (None, false) => ", and it passes through the point the recovery key signed when it was made. What was added or revoked after that day is the node's word: `members` shows the list",
                (None, true) => ". NOT CHECKED: the node chose the roster",
            });
            Ok(true)
        }
        "join" => {
            let devices = match (&roster, unchecked_roster) {
                (Some(head), _) => hsp_sync::members::join_checked(&mut shell, &cfg, head)?,
                (None, true) => hsp_sync::members::join(&mut shell, &cfg)?,
                (None, false) => return Err("--roster HEAD is needed: the ROSTER line the enrolled device showed after `admit` (or `members` shows it). Without it this device would take whatever roster the node serves; --unchecked-roster does that, for a bench".into()),
            };
            println!("JOINED: this device holds the namespace key. The roster has {devices} devices{}", if roster.is_some() { ", and it is the one the enrolled device showed" } else { ". NOT CHECKED against an enrolled device: the node chose the roster" });
            Ok(true)
        }
        _ => Err(format!("unknown command {command}: init, request, enrol, admit, join, bind, members, revoke, recover, new-recovery, repair, check, push, pull, carry-checkpoints, take-checkpoints, pull-snapshot, put-back, snapshot-files, read, verify, remove, snapshot, snapshots, drop-snapshot, restore, usage, limit or schedule")),
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match main_inner(&argv) {
        Ok(true) => println!("RESULT ok"),
        Ok(false) => {
            println!("RESULT attention");
            std::process::exit(2);
        }
        Err(e) => {
            eprintln!("hsp-sync: {e}");
            println!("RESULT failed");
            std::process::exit(1);
        }
    }
}
