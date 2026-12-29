// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Records how well a u-blox M8 module on a serial line receives, and sums a recording up:
//!
//! ```text
//! cargo run --release -p navigation-health --example record -- <device> <new file> [--minutes <n>] [--baud <n>]
//! cargo run --release -p navigation-health --example record -- --sum <file> [--strongest <n>]
//! ```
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

use navigation_health::carrier;
use navigation_health::ubx::{self, Antenna, Flag, Hardware, Message, Reader, Satellite, Status};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

const FORM: &str = "navigation-health recording 1";
/// The text sentences a module sends when it starts: GGA, GLL, GSA, GSV, RMC and VTG.
const SENTENCES: [(u8, u8); 6] = [(0xF0, 0), (0xF0, 1), (0xF0, 2), (0xF0, 3), (0xF0, 4), (0xF0, 5)];
const REPORTS: [(u8, u8); 3] = [ubx::HARDWARE, ubx::SATELLITES, ubx::STATUS];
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

impl Report {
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

    /// Asks for one message at a rate, and waits until the module says it is done.
    fn set(&mut self, message: (u8, u8), rate: u8) -> Result<(), String> {
        for _ in 0..TRIES {
            self.port.write_all(&ubx::set_rate(message, rate)).map_err(|e| format!("the line cannot be written: {e}"))?;
            let until = (self.now_ms)() + ANSWER_MS;
            while (self.now_ms)() < until {
                let mut answer = None;
                self.read(|f| answer = answer.or(ubx::rate_answer(&f))).map_err(|e| format!("the line cannot be read: {e}"))?;
                match answer {
                    Some(true) => return Ok(()),
                    Some(false) => return Err(format!("the module refused message {:02X} {:02X}", message.0, message.1)),
                    None => {}
                }
            }
        }
        Err("the module does not answer. Is it powered, are TX and RX crossed, and is the speed right?".into())
    }

    /// The three reports on and the sentences off, or the other way round.
    fn switch(&mut self, reports: bool) -> Result<(), String> {
        SENTENCES.iter().try_for_each(|m| self.set(*m, !reports as u8))?;
        REPORTS.iter().try_for_each(|m| self.set(*m, reports as u8))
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

/// What a recording holds, in lines of text.
fn sum(text: &str, strongest: u8) -> Result<String, String> {
    let mut lines = text.lines();
    if lines.next() != Some(FORM) {
        return Err("this is not a recording of this program".into());
    }
    let (mut gain, mut noise, mut carriers) = (Vec::new(), Vec::new(), Vec::new());
    let (mut lists, mut fixes, mut with_fix, mut longest, mut last) = (0, 0, 0, 0, 0u64);
    let (mut antennas, mut disturbed, mut doubtful) = ([0u32; 4], [0u32; 4], [0u32; 4]);
    let at = |of: &[(&str, Flag)], v: Flag| of.iter().position(|(_, x)| *x == v).unwrap_or(0);
    for (i, line) in lines.enumerate() {
        let Some((ms, report)) = Report::parse(line).filter(|(ms, _)| *ms >= last) else {
            return Err(format!("line {} is not a report", i + 2));
        };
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
    const USAGE: &str = "usage: record <device> <new file> [--minutes <n>] [--baud <n>]\n       record --sum <file> [--strongest <n>]";
    let (mut names, mut minutes, mut baud, mut strongest, mut summing) = (Vec::new(), 10u32, 9_600u32, 4u8, false);
    let mut args = args.iter();
    while let Some(a) = args.next() {
        let mut number = |low: u32, high: u32| args.next().and_then(|n| n.parse::<u32>().ok()).filter(|n| (low..=high).contains(n)).ok_or(USAGE);
        match a.as_str() {
            "--minutes" => minutes = number(1, 7 * 24 * 60)?,
            "--baud" => baud = number(4_800, 921_600)?,
            "--strongest" => strongest = number(1, 32)? as u8,
            "--sum" => summing = true,
            a if a.starts_with("--") => return Err(USAGE.into()),
            a => names.push(a),
        }
    }
    match (summing, names.as_slice()) {
        (true, [file]) => {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            print!("{}", sum(&text, strongest)?);
            Ok(())
        }
        (false, [device, file]) => {
            if std::path::Path::new(file).exists() {
                return Err(format!("{file} is there already; nothing is written over"));
            }
            let start = Instant::now();
            let port = open(device, baud)?;
            let mut module = Module::new(port, || {
                let ms = start.elapsed().as_millis() as u64;
                // a line that is gone may give nothing at once, over and over
                std::thread::sleep(Duration::from_millis(2));
                ms
            });
            module.switch(true)?;
            let mut out = OpenOptions::new().write(true).create_new(true).open(file).map_err(|e| format!("{file}: {e}"))?;
            writeln!(out, "{FORM}").map_err(|e| format!("{file}: {e}"))?;
            println!("recording for {minutes} minutes; no position is written");
            let written = module.record(&mut out, minutes as u64 * 60_000);
            let back = module.switch(false);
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
        deaf: u32,
        refuses: bool,
        quiet_from: u64,
    }

    impl<'a> StandIn<'a> {
        fn new(clock: &'a Cell<u64>) -> Self {
            StandIn { clock, on: SENTENCES.into(), line: VecDeque::new(), sent: 0, deaf: 0, refuses: false, quiet_from: u64::MAX }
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
            assert_eq!((bytes.len(), &bytes[..6]), (11, &[0xB5, 0x62, 6, 1, 3, 0][..]), "nothing else is asked of the module");
            assert_eq!(ubx::checksum(&bytes[2..9]), bytes[9..]);
            if self.deaf > 0 {
                self.deaf -= 1;
                return Ok(11);
            }
            if !self.refuses {
                if bytes[8] == 0 { self.on.remove(&(bytes[6], bytes[7])) } else { self.on.insert((bytes[6], bytes[7])) };
            }
            self.line.extend(framed(5, !self.refuses as u8, &[6, 1]));
            Ok(11)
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
        m.switch(true).unwrap();
        assert_eq!(m.port.on, REPORTS.into());
        let mut out = format!("{FORM}\n").into_bytes();
        let written = m.record(&mut out, 60_000).unwrap();
        // the time is up in the middle of the last second's reports
        assert_eq!(written, Written { gain: 59, satellites: 59, fix: 60, refused: 0, silent: false });
        m.switch(false).unwrap();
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
    fn a_deaf_module_a_refusal_and_a_silence_are_said() {
        let clock = Cell::new(0);
        let err = |s: StandIn<'_>| Module::new(s, || clock.get()).switch(true).unwrap_err();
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
