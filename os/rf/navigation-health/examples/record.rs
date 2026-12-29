// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Records how well a u-blox M8 or F10 module on a serial line receives, sums a recording
//! up, and tries limits out on one:
//!
//! ```text
//! cargo run --release -p navigation-health --example record -- <device> <new file> [--module m8|f10] [--minutes <n>] [--baud <n>]
//! cargo run --release -p navigation-health --example record -- --sum <file> [--strongest <n>]
//! cargo run --release -p navigation-health --example record -- --try <file> --gain <low>-<high> --carrier <low>-<high> \
//!     [--strongest <n>] [--hold <s>] [--clear <s>] [--gap <s>] [--pair <s>]
//! ```
//!
//! `--try` runs [`navigation_health::Health`] over a recording and prints what it would have
//! said. The gain's range is in the module's figure, the carrier's in dB-Hz (`35-45.5`). The
//! times this tool takes when none are given are there to begin with, and are printed; no
//! module has been measured to choose them.
//!
//! **No position is written, and nothing one can be worked out from.** Of the module's
//! reports only what [`navigation_health::ubx`] reads is kept: gain, noise, antenna, fix or
//! none, the module's two flags, and of each satellite its system, carrier to noise and
//! quality. Not which satellite, not where in the sky, and no date or time of day: times
//! are counted from the start.
//!
//! It switches three reports on in the module and its text sentences off, since both do
//! not fit a line of 9600 baud. At the end it switches them back to what the module sends
//! when it starts. Nothing is saved in the module. Stopped by hand, it leaves the module
//! as it is, and what was recorded stays in the file.
//!
//! A host tool for the bench, not part of what runs on heqk. It uses `stty` to set the line.
//!
//! # The file
//!
//! A line of text a report, after a first line that names the form:
//!
//! ```text
//! <ms> gain <gain> <noise> <antenna> <flag>
//! <ms> satellites <system>:<carrier>:<quality> ...
//! <ms> fix <yes|no> <flag>
//! ```

use navigation_health::ubx::{self, Antenna, Flag, Frame, Hardware, Message, Reader, Satellite, Status};
use navigation_health::{carrier, Change, Fact, Health, Picture, Setup};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const FORM: &str = "navigation-health recording 1";
/// The text sentences a module sends when it starts: GGA, GLL, GSA, GSV, RMC and VTG.
const SENTENCES: [(u8, u8); 6] = [(0xF0, 0), (0xF0, 1), (0xF0, 2), (0xF0, 3), (0xF0, 4), (0xF0, 5)];
const REPORTS: [(u8, u8); 3] = [ubx::HARDWARE, ubx::SATELLITES, ubx::STATUS];
/// The same for an F10, by the keys of their rates on its first serial line, from section
/// 4.9.10 of its interface description. The gain is in another message there.
const F10_SENTENCES: [u32; 6] = [0x2091_00BB, 0x2091_00CA, 0x2091_00C0, 0x2091_00C5, 0x2091_00AC, 0x2091_00B1];
const F10_REPORTS: [u32; 3] = [0x2091_035A, 0x2091_0016, 0x2091_001B];
/// The manual gives an answer a second. The line may still hold a second of sentences.
const ANSWER_MS: u64 = 3_000;
const TRIES: u32 = 3;
/// So long without a report, and the recording ends.
const SILENT_MS: u64 = 15_000;

const ANTENNAS: [(&str, Antenna); 4] = [("unknown", Antenna::Unknown), ("fine", Antenna::Fine), ("short", Antenna::Short), ("open", Antenna::Open)];
const FLAGS: [(&str, Flag); 4] = [("unknown", Flag::Unknown), ("no", Flag::No), ("yes", Flag::Yes), ("strongly", Flag::Strongly)];

fn word<T: PartialEq>(of: &[(&'static str, T)], value: T) -> &'static str {
    of.iter().find(|(_, v)| *v == value).map_or("unknown", |(w, _)| w)
}

fn value<T: Copy>(of: &[(&str, T)], word: &str) -> Option<T> {
    of.iter().find(|(w, _)| *w == word).map(|(_, v)| *v)
}

#[derive(Debug, Clone, PartialEq)]
enum Report {
    Gain(Hardware),
    Satellites(Vec<Satellite>),
    Fix(Status),
}

/// Which module is on the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    M8,
    F10,
}

impl Kind {
    /// The speed it starts with, from its data sheet or interface description.
    const fn baud(self) -> u32 {
        match self {
            Kind::M8 => 9_600,
            Kind::F10 => 38_400,
        }
    }

    /// The requests that put the reports on and the sentences off, or the other way round.
    fn requests(self, reports: bool) -> Vec<Vec<u8>> {
        let (on, off) = (reports as u8, !reports as u8);
        match self {
            Kind::M8 => SENTENCES.iter().map(|m| (m, off)).chain(REPORTS.iter().map(|m| (m, on))).map(|(m, r)| ubx::set_rate(*m, r).to_vec()).collect(),
            Kind::F10 => F10_SENTENCES.iter().map(|k| (k, off)).chain(F10_REPORTS.iter().map(|k| (k, on))).map(|(k, r)| ubx::set_rate_by_key(*k, r).to_vec()).collect(),
        }
    }
}

impl Report {
    /// The message it was, with nought in every place that was not kept, for the rule.
    fn frame(&self) -> ((u8, u8), Vec<u8>) {
        match self {
            Report::Gain(h) => {
                let mut p = vec![0; 60];
                p[16..18].copy_from_slice(&h.noise.to_le_bytes());
                p[18..20].copy_from_slice(&h.gain.to_le_bytes());
                p[20] = match h.antenna {
                    Antenna::Unknown => 1,
                    Antenna::Fine => 2,
                    Antenna::Short => 3,
                    Antenna::Open => 4,
                };
                (ubx::HARDWARE, p)
            }
            Report::Satellites(list) => {
                let mut p = vec![0, 0, 0, 0, 1, list.len() as u8, 0, 0];
                list.iter().for_each(|s| p.extend([s.system, 0, s.carrier, 0, 0, 0, 0, 0, s.quality, 0, 0, 0]));
                (ubx::SATELLITES, p)
            }
            Report::Fix(s) => {
                let mut p = vec![0; 16];
                (p[4], p[5]) = if s.fix { (3, 1) } else { (0, 0) };
                (ubx::STATUS, p)
            }
        }
    }

    fn of(message: &Message<'_>) -> Report {
        match message {
            Message::Hardware(h) => Report::Gain(*h),
            Message::Satellites(s) => Report::Satellites(s.iter().collect()),
            Message::Status(s) => Report::Fix(*s),
        }
    }

    fn line(&self, ms: u64) -> String {
        match self {
            Report::Gain(h) => format!("{ms} gain {} {} {} {}\n", h.gain, h.noise, word(&ANTENNAS, h.antenna), word(&FLAGS, h.disturbed)),
            Report::Satellites(list) => {
                let list: String = list.iter().map(|s| format!(" {}:{}:{}", s.system, s.carrier, s.quality)).collect();
                format!("{ms} satellites{list}\n")
            }
            Report::Fix(s) => format!("{ms} fix {} {}\n", if s.fix { "yes" } else { "no" }, word(&FLAGS, s.doubtful)),
        }
    }

    fn parse(line: &str) -> Option<(u64, Report)> {
        let mut words = line.split(' ');
        let ms = words.next()?.parse().ok()?;
        let kind = words.next()?;
        let rest: Vec<&str> = words.collect();
        let report = match (kind, rest.as_slice()) {
            ("gain", [gain, noise, antenna, flag]) => {
                let gain = gain.parse().ok().filter(|g| *g <= ubx::FULL_GAIN)?;
                Report::Gain(Hardware { gain, noise: noise.parse().ok()?, antenna: value(&ANTENNAS, antenna)?, disturbed: value(&FLAGS, flag)? })
            }
            ("satellites", list) => Report::Satellites(list.iter().map(|s| {
                let mut of = s.split(':').map(|n| n.parse::<u8>().ok());
                let one = Satellite { system: of.next()??, carrier: of.next()??, quality: of.next()??.min(8) };
                (of.next().is_none() && one.quality < 8).then_some(one)
            }).collect::<Option<_>>()?),
            ("fix", [fix, flag]) => Report::Fix(Status { fix: value(&[("yes", true), ("no", false)], fix)?, doubtful: value(&FLAGS, flag)? }),
            _ => return None,
        };
        Some((ms, report))
    }
}

/// How many of each report were written.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Written {
    gain: u32,
    satellites: u32,
    fix: u32,
    /// Reports of the three that did not fit their layout.
    refused: u32,
    /// Whether it ended because nothing came any more.
    silent: bool,
}

/// The module on its line. `now_ms` counts from the start; a read gives nothing after half
/// a second without a byte.
struct Module<P, C> {
    port: P,
    now_ms: C,
    reader: Box<Reader>,
}

impl<P: Read + Write, C: FnMut() -> u64> Module<P, C> {
    fn new(port: P, now_ms: C) -> Self {
        Module { port, now_ms, reader: Box::new(Reader::new()) }
    }

    fn read(&mut self, sink: impl FnMut(ubx::Frame<'_>)) -> std::io::Result<()> {
        let mut some = [0u8; 512];
        match self.port.read(&mut some) {
            Ok(n) => self.reader.push(&some[..n], sink),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Sends one request, and waits until the module says it is done.
    fn set(&mut self, request: &[u8]) -> Result<(), String> {
        for _ in 0..TRIES {
            self.port.write_all(request).map_err(|e| format!("the line cannot be written: {e}"))?;
            let until = (self.now_ms)() + ANSWER_MS;
            while (self.now_ms)() < until {
                let mut answer = None;
                self.read(|f| answer = answer.or(ubx::rate_answer(&f))).map_err(|e| format!("the line cannot be read: {e}"))?;
                match answer {
                    Some(true) => return Ok(()),
                    Some(false) => return Err(format!("the module refused {request:02X?}; is it the kind that was named?")),
                    None => {}
                }
            }
        }
        Err("the module does not answer. Is it powered, are TX and RX crossed, and is the speed right?".into())
    }

    /// The three reports on and the sentences off, or the other way round.
    fn switch(&mut self, kind: Kind, reports: bool) -> Result<(), String> {
        kind.requests(reports).iter().try_for_each(|r| self.set(r))
    }

    fn record(&mut self, out: &mut impl Write, for_ms: u64) -> Result<Written, String> {
        let start = (self.now_ms)();
        let (mut written, mut last) = (Written::default(), start);
        loop {
            let now = (self.now_ms)();
            if now - start >= for_ms {
                return Ok(written);
            }
            if now - last > SILENT_MS {
                written.silent = true;
                return Ok(written);
            }
            let mut lines = String::new();
            self.read(|f| match ubx::read(&f) {
                Ok(Some(m)) => {
                    let report = Report::of(&m);
                    match report {
                        Report::Gain(_) => written.gain += 1,
                        Report::Satellites(_) => written.satellites += 1,
                        Report::Fix(_) => written.fix += 1,
                    }
                    lines += &report.line(now - start);
                    last = now;
                }
                Ok(None) => {}
                Err(_) => written.refused += 1,
            })
            .map_err(|e| format!("the line cannot be read: {e}"))?;
            out.write_all(lines.as_bytes()).map_err(|e| format!("the file cannot be written: {e}"))?;
        }
    }
}

/// Lowest, 1 in 100, middle, 99 in 100 and highest.
fn spread(mut of: Vec<u16>) -> Option<[u16; 5]> {
    of.sort_unstable();
    let last = of.len().checked_sub(1)?;
    Some([0, 1, 50, 99, 100].map(|p| of[last * p / 100]))
}

/// The reports of a recording, in order.
fn reports(text: &str) -> Result<Vec<(u64, Report)>, String> {
    let mut lines = text.lines();
    if lines.next() != Some(FORM) {
        return Err("this is not a recording of this program".into());
    }
    let mut last = 0;
    lines
        .enumerate()
        .map(|(i, line)| {
            let r = Report::parse(line).filter(|(ms, _)| *ms >= last).ok_or_else(|| format!("line {} is not a report", i + 2))?;
            last = r.0;
            Ok(r)
        })
        .collect()
}

/// `low-high`, each with up to two digits behind a point, in hundredths.
fn range(text: &str) -> Option<(u32, u32)> {
    let hundredths = |t: &str| {
        let (whole, part) = t.split_once('.').unwrap_or((t, "0"));
        let digits = |t: &str| (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit())).then(|| t.parse::<u32>().ok()).flatten();
        let part = match part.len() {
            1 => digits(part)? * 10,
            2 => digits(part)?,
            _ => return None,
        };
        digits(whole)?.checked_mul(100)?.checked_add(part)
    };
    let (low, high) = text.split_once('-')?;
    Some((hundredths(low)?, hundredths(high)?))
}

fn clock(us: u64) -> String {
    let s = us / 1_000_000;
    format!("{}:{:02}:{:02}", s / 3_600, s / 60 % 60, s % 60)
}

/// What the rule says of a recording with these limits, in lines of text.
fn try_out(text: &str, setup: Setup) -> Result<String, String> {
    let mut health = Health::new(setup).ok_or("these limits cannot be: is a range the wrong way round, or the gain above 8191?")?;
    let mut out = format!(
        "gain {} to {}, carrier to noise of the {} strongest {}.{:02} to {}.{:02} dB-Hz\n\
         said after {} s out of it, or {} s back in it; reports up to {} s apart are one stretch, a gain up to {} s old counts\n",
        setup.gain.0, setup.gain.1, setup.strongest, setup.carrier_cdb.0 / 100, setup.carrier_cdb.0 % 100, setup.carrier_cdb.1 / 100, setup.carrier_cdb.1 % 100,
        setup.hold_us / 1_000_000, setup.clear_us / 1_000_000, setup.max_gap_us / 1_000_000, setup.pair_us / 1_000_000
    );
    for (ms, report) in reports(text)? {
        let ((class, id), payload) = report.frame();
        let Ok(Some(message)) = ubx::read(&Frame { class, id, payload: &payload }) else { return Err("a report that does not read back".into()) };
        let Some(Change { fact, since_us, at_us }) = health.on(&message, ms * 1_000) else { continue };
        let what = match fact {
            Fact::Reception { picture, gain, carrier_cdb } => {
                let what = match picture {
                    Picture::Usual => "reception as usual",
                    Picture::BothFell => "both fell: reception degraded",
                    Picture::GainFellCarrierRose => "the gain fell and the carrier rose",
                    Picture::Other => "out of range in another way",
                };
                let carrier = carrier_cdb.map_or("too few satellites".into(), |c| format!("carrier {}.{:02}", c / 100, c % 100));
                format!("{what} (gain {gain}, {carrier})")
            }
            Fact::Fix(true) => "a fix".into(),
            Fact::Fix(false) => "the fix is lost".into(),
            Fact::Antenna(true) => "the antenna is fine".into(),
            Fact::Antenna(false) => "the antenna is shorted or open".into(),
        };
        out += &format!("{}  since {}  {what}\n", clock(at_us), clock(since_us));
    }
    let s = health.stats();
    Ok(out + &format!("{} reports, {} times something was said; {} satellite lists had no gain beside them\n", s.reports, s.changes, s.unpaired))
}

/// What a recording holds, in lines of text.
fn sum(text: &str, strongest: u8) -> Result<String, String> {
    let (mut gain, mut noise, mut carriers) = (Vec::new(), Vec::new(), Vec::new());
    let (mut lists, mut fixes, mut with_fix, mut longest, mut last) = (0, 0, 0, 0, 0u64);
    let (mut antennas, mut disturbed, mut doubtful) = ([0u32; 4], [0u32; 4], [0u32; 4]);
    let at = |of: &[(&str, Flag)], v: Flag| of.iter().position(|(_, x)| *x == v).unwrap_or(0);
    for (ms, report) in reports(text)? {
        longest = longest.max(ms - last);
        last = ms;
        match report {
            Report::Gain(h) => {
                gain.push(h.gain);
                noise.push(h.noise);
                antennas[ANTENNAS.iter().position(|(_, a)| *a == h.antenna).unwrap_or(0)] += 1;
                disturbed[at(&FLAGS, h.disturbed)] += 1;
            }
            Report::Satellites(list) => {
                lists += 1;
                carriers.extend(carrier(list.into_iter(), strongest));
            }
            Report::Fix(s) => {
                fixes += 1;
                with_fix += s.fix as u32;
                doubtful[at(&FLAGS, s.doubtful)] += 1;
            }
        }
    }
    let row = |of: Vec<u16>, hundredths: bool| match spread(of) {
        None => "no figure".to_string(),
        Some(s) => s.map(|v| if hundredths { format!("{}.{:02}", v / 100, v % 100) } else { v.to_string() }).join("  "),
    };
    let counts = |names: [&str; 4], of: [u32; 4]| names.iter().zip(of).filter(|(_, n)| *n > 0).map(|(w, n)| format!("{w} {n}")).collect::<Vec<_>>().join(", ");
    let flags = FLAGS.map(|(w, _)| w);
    let (gains, enough) = (gain.len(), carriers.len());
    Ok(format!(
        "{} s, the longest silence {} ms\n\
         lowest, 1 in 100, middle, 99 in 100, highest:\n\
         \x20 gain (of {}): {}\n\
         \x20 noise: {}\n\
         \x20 carrier to noise of the {strongest} strongest, dB-Hz: {}\n\
         reports: {gains} of the gain, {lists} of satellites ({enough} with enough of them), {fixes} of the fix ({with_fix} with one)\n\
         antenna: {}\n\
         the module's own word, reception disturbed: {}\n\
         the module's own word, signals doubtful: {}\n",
        last / 1_000, longest, ubx::FULL_GAIN, row(gain, false), row(noise, false), row(carriers, true),
        counts(ANTENNAS.map(|(w, _)| w), antennas), counts(flags, disturbed), counts(flags, doubtful)
    ))
}

/// The serial line, raw, eight bits, no parity, and reads that end after half a second.
fn open(device: &str, baud: u32) -> Result<File, String> {
    use std::os::unix::fs::FileTypeExt;
    let is_line = std::fs::metadata(device).map_err(|e| format!("{device}: {e}"))?.file_type().is_char_device();
    if !is_line {
        return Err(format!("{device} is not a serial line"));
    }
    // held open while `stty` sets it: closing the last handle would put the settings back
    let port = OpenOptions::new().read(true).write(true).open(device).map_err(|e| format!("{device}: {e}"))?;
    let which = if cfg!(target_os = "linux") { "-F" } else { "-f" };
    let set = std::process::Command::new("stty")
        .args([which, device, &baud.to_string(), "raw", "-echo", "cs8", "-parenb", "-cstopb", "-crtscts", "clocal", "min", "0", "time", "5"])
        .status()
        .map_err(|e| format!("stty: {e}"))?;
    set.success().then_some(port).ok_or_else(|| format!("stty could not set {device}"))
}

fn run(args: &[String]) -> Result<(), String> {
    const USAGE: &str = "usage: record <device> <new file> [--module m8|f10] [--minutes <n>] [--baud <n>]\n       record --sum <file> [--strongest <n>]\n       record --try <file> --gain <low>-<high> --carrier <low>-<high> [--strongest <n>]\n              [--hold <s>] [--clear <s>] [--gap <s>] [--pair <s>]";
    let (mut names, mut minutes, mut baud, mut strongest, mut summing) = (Vec::new(), 10u32, None, 4u8, false);
    let (mut trying, mut kind, mut gain, mut carriers) = (false, Kind::M8, None, None);
    let (mut hold, mut clear, mut gap, mut pair) = (10u32, 30u32, 5u32, 2u32);
    let mut args = args.iter();
    while let Some(a) = args.next() {
        if matches!(a.as_str(), "--module" | "--gain" | "--carrier") {
            let v = args.next().ok_or(USAGE)?;
            match a.as_str() {
                "--module" => kind = value(&[("m8", Kind::M8), ("f10", Kind::F10)], v).ok_or(USAGE)?,
                "--gain" => gain = Some(range(v).filter(|(l, h)| l % 100 == 0 && h % 100 == 0).ok_or(USAGE)?),
                _ => carriers = Some(range(v).ok_or(USAGE)?),
            }
            continue;
        }
        let mut number = |low: u32, high: u32| args.next().and_then(|n| n.parse::<u32>().ok()).filter(|n| (low..=high).contains(n)).ok_or(USAGE);
        match a.as_str() {
            "--minutes" => minutes = number(1, 7 * 24 * 60)?,
            "--baud" => baud = Some(number(4_800, 921_600)?),
            "--hold" => hold = number(0, 3_600)?,
            "--clear" => clear = number(0, 3_600)?,
            "--gap" => gap = number(1, 3_600)?,
            "--pair" => pair = number(1, 3_600)?,
            "--strongest" => strongest = number(1, 32)? as u8,
            "--sum" => summing = true,
            "--try" => trying = true,
            a if a.starts_with("--") => return Err(USAGE.into()),
            a => names.push(a),
        }
    }
    let us = |s: u32| s as u64 * 1_000_000;
    let small = |(l, h): (u32, u32), by: u32| Some((u16::try_from(l / by).ok()?, u16::try_from(h / by).ok()?));
    match (summing, trying, names.as_slice()) {
        (false, true, [file]) => {
            let (gain, carrier_cdb) = gain.and_then(|g| small(g, 100)).zip(carriers.and_then(|c| small(c, 1))).ok_or(USAGE)?;
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            print!("{}", try_out(&text, Setup { gain, carrier_cdb, strongest, hold_us: us(hold), clear_us: us(clear), max_gap_us: us(gap), pair_us: us(pair) })?);
            Ok(())
        }
        (true, false, [file]) => {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            print!("{}", sum(&text, strongest)?);
            Ok(())
        }
        (false, false, [device, file]) => {
            if std::path::Path::new(file).exists() {
                return Err(format!("{file} is there already; nothing is written over"));
            }
            let start = Instant::now();
            let port = open(device, baud.unwrap_or(kind.baud()))?;
            let mut module = Module::new(port, || {
                let ms = start.elapsed().as_millis() as u64;
                // a line that is gone may give nothing at once, over and over
                std::thread::sleep(Duration::from_millis(2));
                ms
            });
            module.switch(kind, true)?;
            let mut out = OpenOptions::new().write(true).create_new(true).open(file).map_err(|e| format!("{file}: {e}"))?;
            writeln!(out, "{FORM}").map_err(|e| format!("{file}: {e}"))?;
            println!("recording for {minutes} minutes; no position is written");
            let written = module.record(&mut out, minutes as u64 * 60_000);
            let back = module.switch(kind, false);
            let written = written?;
            println!("written: {} of the gain, {} of satellites, {} of the fix; refused: {}", written.gain, written.satellites, written.fix, written.refused);
            if written.silent {
                println!("it ended early: no report for {} s", SILENT_MS / 1_000);
            }
            if let Err(why) = back {
                println!("the module was not switched back ({why}); taking its power away does that");
            }
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

fn main() {
    if let Err(why) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("{why}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::{BTreeSet, VecDeque};

    fn framed(class: u8, id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xB5, 0x62, class, id, payload.len() as u8, 0];
        out.extend(payload);
        let sum = ubx::checksum(&out[2..]);
        out.extend(sum);
        out
    }

    /// A module made up here: it sends sentences at first, does what it is asked, and
    /// sends once a second. A read of nothing takes half a second.
    struct StandIn<'a> {
        clock: &'a Cell<u64>,
        on: BTreeSet<(u8, u8)>,
        line: VecDeque<u8>,
        sent: u64,
        kind: Kind,
        deaf: u32,
        refuses: bool,
        quiet_from: u64,
    }

    impl<'a> StandIn<'a> {
        fn new(clock: &'a Cell<u64>) -> Self {
            StandIn { clock, on: SENTENCES.into(), line: VecDeque::new(), sent: 0, kind: Kind::M8, deaf: 0, refuses: false, quiet_from: u64::MAX }
        }

        fn second(&mut self) {
            if self.clock.get() >= self.quiet_from {
                return;
            }
            for m in &self.on {
                self.line.extend(match *m {
                    ubx::HARDWARE => {
                        let mut p = [0xEE; 60];
                        p[16..23].copy_from_slice(&[90, 0, 0xA0, 0x0F, 2, 1, 1 << 2]);
                        framed(m.0, m.1, &p)
                    }
                    ubx::BANDS => {
                        let mut p = [0xEE; 52];
                        (p[0], p[1]) = (0, 2);
                        (p[4], p[28]) = (1, 0);
                        p[29..31].copy_from_slice(&[1, 2]);
                        p[40..44].copy_from_slice(&[90, 0, 0xA0, 0x0F]);
                        framed(m.0, m.1, &p)
                    }
                    ubx::SATELLITES => {
                        let one = |system: u8, carrier: u8| [system, 0xEE, carrier, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEF, 0xEE, 0xEE, 0xEE];
                        let list = [one(0, 40), one(2, 41), one(0, 42), one(2, 43), one(6, 50)].concat();
                        framed(m.0, m.1, &[&[0xEE, 0xEE, 0xEE, 0xEE, 1, 5, 0xEE, 0xEE], &list[..]].concat())
                    }
                    ubx::STATUS => framed(m.0, m.1, &[0xEE, 0xEE, 0xEE, 0xEE, 3, 1, 0xEE, 1 << 3, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE, 0xEE]),
                    _ => b"$GNGLL,A PLACE,*00\r\n".to_vec(),
                });
            }
        }
    }

    impl Read for StandIn<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.line.is_empty() {
                self.clock.set(self.clock.get() + 500);
                if self.clock.get() / 1_000 > self.sent {
                    self.sent = self.clock.get() / 1_000;
                    self.second();
                }
            }
            let n = self.line.len().min(out.len()).min(37);
            self.line.drain(..n).zip(out).for_each(|(b, o)| *o = b);
            Ok(n)
        }
    }

    impl Write for StandIn<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let n = bytes.len();
            assert_eq!(ubx::checksum(&bytes[2..n - 2]), bytes[n - 2..]);
            // nothing else is asked of the module, and nothing is saved in it
            let (message, rate, id) = match self.kind {
                Kind::M8 => {
                    assert_eq!((n, &bytes[..6]), (11, &[0xB5, 0x62, 6, 1, 3, 0][..]));
                    ((bytes[6], bytes[7]), bytes[8], 1)
                }
                Kind::F10 => {
                    assert_eq!((n, &bytes[..10]), (17, &[0xB5, 0x62, 6, 0x8A, 9, 0, 0, 1, 0, 0][..]));
                    let key = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
                    // copied from the manual's table a second time, not taken from the program
                    let message = match key {
                        0x209100BB => (0xF0, 0),
                        0x209100CA => (0xF0, 1),
                        0x209100C0 => (0xF0, 2),
                        0x209100C5 => (0xF0, 3),
                        0x209100AC => (0xF0, 4),
                        0x209100B1 => (0xF0, 5),
                        0x2091035A => (0x0A, 0x38),
                        0x20910016 => (0x01, 0x35),
                        0x2091001B => (0x01, 0x03),
                        _ => panic!("a key it does not have: {key:08X}"),
                    };
                    (message, bytes[14], 0x8A)
                }
            };
            if self.deaf > 0 {
                self.deaf -= 1;
                return Ok(n);
            }
            if !self.refuses {
                if rate == 0 { self.on.remove(&message) } else { self.on.insert(message) };
            }
            self.line.extend(framed(5, !self.refuses as u8, &[6, id]));
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_module_is_switched_recorded_and_switched_back() {
        let clock = Cell::new(0);
        // the first two requests are lost on the way
        let stand_in = StandIn { deaf: 2, ..StandIn::new(&clock) };
        let mut m = Module::new(stand_in, || clock.get());
        m.switch(Kind::M8, true).unwrap();
        assert_eq!(m.port.on, REPORTS.into());
        let mut out = format!("{FORM}\n").into_bytes();
        let written = m.record(&mut out, 60_000).unwrap();
        // the time is up in the middle of the last second's reports
        assert_eq!(written, Written { gain: 59, satellites: 59, fix: 60, refused: 0, silent: false });
        m.switch(Kind::M8, false).unwrap();
        assert_eq!(m.port.on, SENTENCES.into(), "what a module sends when it starts");

        let text = String::from_utf8(out).unwrap();
        // what was not to be read was 238 in every byte, and a sentence said a place
        assert!(!text.contains("238") && !text.contains("PLACE"));
        let second: Vec<&str> = text.lines().skip(1).take(3).map(|l| l.split_once(' ').unwrap().1).collect();
        assert_eq!(second, ["fix yes no", "satellites 0:40:7 2:41:7 0:42:7 2:43:7 6:50:7", "gain 4000 90 fine no"]);
        let sum = sum(&text, 4).unwrap();
        for has in ["gain (of 8191): 4000  4000  4000", "dB-Hz: 41.50  41.50", "60 of the fix (60 with one)", "antenna: fine 59\n", "doubtful: no 60\n"] {
            assert!(sum.contains(has), "{has} in\n{sum}");
        }
    }

    #[test]
    fn an_f10_gives_the_same_recording_by_its_own_messages() {
        let clock = Cell::new(0);
        let mut m = Module::new(StandIn { kind: Kind::F10, ..StandIn::new(&clock) }, || clock.get());
        m.switch(Kind::F10, true).unwrap();
        assert_eq!(m.port.on, [ubx::BANDS, ubx::SATELLITES, ubx::STATUS].into());
        let mut out = Vec::new();
        let written = m.record(&mut out, 60_000).unwrap();
        assert!(written.gain >= 59 && written.satellites >= 59 && written.fix >= 59 && written.refused == 0);
        m.switch(Kind::F10, false).unwrap();
        assert_eq!(m.port.on, SENTENCES.into());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(" gain 4000 90 fine no\n") && !text.contains("238"));
    }

    #[test]
    fn limits_are_tried_on_a_recording() {
        let mut text = format!("{FORM}\n");
        // forty seconds as usual, twenty of both fallen, forty as usual
        for s in 0..100u64 {
            let bad = (40..60).contains(&s);
            let (gain, carrier) = if bad { (900, 25) } else { (4_000, 41) };
            text += &format!("{0} gain {gain} 90 unknown unknown\n{0} satellites{1}\n{0} fix yes no\n", s * 1_000, format!(" 0:{carrier}:7").repeat(4));
        }
        let setup = Setup { gain: (3_000, 5_000), carrier_cdb: (3_500, 4_550), strongest: 4, hold_us: 10_000_000, clear_us: 30_000_000, max_gap_us: 5_000_000, pair_us: 2_000_000 };
        let said = try_out(&text, setup).unwrap();
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(lines[0], "gain 3000 to 5000, carrier to noise of the 4 strongest 35.00 to 45.50 dB-Hz");
        assert_eq!(lines[2..], [
            "0:00:31  since 0:00:00  reception as usual (gain 4000, carrier 41.00)",
            "0:00:31  since 0:00:00  a fix",
            "0:00:51  since 0:00:40  both fell: reception degraded (gain 900, carrier 25.00)",
            "0:01:31  since 0:01:00  reception as usual (gain 4000, carrier 41.00)",
            "300 reports, 4 times something was said; 0 satellite lists had no gain beside them",
        ]);
        assert!(try_out(&text, Setup { gain: (5, 4), ..setup }).is_err());
        assert_eq!(clock(3_661_000_000), "1:01:01");
    }

    #[test]
    fn a_range_is_read_in_hundredths() {
        assert_eq!([range("35-45.5"), range("0.05-7.25"), range("3000-5000")], [Some((3_500, 4_550)), Some((5, 725)), Some((300_000, 500_000))]);
        for bad in ["", "35", "-35", "35-", "a-b", "1.-2", "1.234-2", "+1-2", "1-2-3", "99999999-1"] {
            assert_eq!(range(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_report_reads_back_from_its_frame() {
        let list = Report::Satellites(vec![Satellite { system: 2, carrier: 40, quality: 5 }; 255]);
        let gain = |antenna| Report::Gain(Hardware { gain: 4_321, noise: 7, antenna, disturbed: Flag::Unknown });
        let fix = |fix| Report::Fix(Status { fix, doubtful: Flag::Unknown });
        for r in ANTENNAS.map(|(_, a)| gain(a)).into_iter().chain([list, fix(true), fix(false)]) {
            let ((class, id), payload) = r.frame();
            assert_eq!(Report::of(&ubx::read(&Frame { class, id, payload: &payload }).unwrap().unwrap()), r);
        }
    }

    #[test]
    fn a_deaf_module_a_refusal_and_a_silence_are_said() {
        let clock = Cell::new(0);
        let err = |s: StandIn<'_>| Module::new(s, || clock.get()).switch(Kind::M8, true).unwrap_err();
        assert!(err(StandIn { deaf: 3, ..StandIn::new(&clock) }).contains("does not answer"));
        assert!(err(StandIn { refuses: true, ..StandIn::new(&clock) }).contains("refused"));
        let from = clock.get();
        let mut m = Module::new(StandIn { on: REPORTS.into(), quiet_from: from + 10_000, ..StandIn::new(&clock) }, || clock.get());
        let written = m.record(&mut Vec::new(), 3_600_000).unwrap();
        assert!(written.silent && written.gain > 0);
        assert!(clock.get() - from < 30_000);
    }

    #[test]
    fn a_line_comes_back_as_the_report_it_was() {
        let mut reports = vec![Report::Satellites(vec![]), Report::Satellites(vec![Satellite { system: 6, carrier: 255, quality: 7 }; 3])];
        for (i, (_, antenna)) in ANTENNAS.into_iter().enumerate() {
            let flag = FLAGS[i].1;
            reports.push(Report::Gain(Hardware { gain: 8_191, noise: 65_535, antenna, disturbed: flag }));
            reports.push(Report::Fix(Status { fix: i % 2 == 0, doubtful: flag }));
        }
        for r in reports {
            let line = r.line(12_345);
            assert_eq!(Report::parse(line.trim_end_matches('\n')), Some((12_345, r)));
        }
        for bad in ["", "5", "5 gain 8192 1 fine no", "5 gain 1 1 fine", "5 satellites 0:1", "5 satellites 0:1:8", "5 satellites 0:1:2:3", "5 fix maybe no", "5 place 1 2", "x fix yes no"] {
            assert_eq!(Report::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_sum_is_worked_out_by_hand_and_a_file_that_is_none_is_refused() {
        assert_eq!(spread((0..=200).rev().collect()), Some([0, 2, 100, 198, 200]));
        assert_eq!((spread(vec![7]), spread(vec![])), (Some([7; 5]), None));
        assert!(sum("something else\n", 4).is_err());
        let text = format!("{FORM}\n0 fix no unknown\n4000 satellites 0:30:7\n");
        let of = |n| sum(&text, n).unwrap();
        assert!(of(1).contains("4 s, the longest silence 4000 ms") && of(1).contains("dB-Hz: 30.00") && of(1).contains("gain (of 8191): no figure"));
        assert!(of(2).contains("1 of satellites (0 with enough of them)"));
        assert_eq!(sum(&format!("{text}3999 fix no no\n"), 4), Err("line 4 is not a report".into()));
    }
}
