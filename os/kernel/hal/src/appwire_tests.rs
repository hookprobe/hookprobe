// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A stand-in for the library that speaks to the other side, a stand-in for that side, and programs that lie.
extern crate std;
use super::*;
use crate::appline::{OPEN_MS, OVER, PAUSE_MS, READY_MS};
use std::{collections::BTreeMap, string::String, vec, vec::Vec};

const OUT: usize = 64;
type W = Wire<3, 40, OUT>;
const CLOCK: u64 = 1_800_000_000;
const SECRET: &[u8] = b"the password";

/// The same numbers each time.
struct Dice(u64);
impl Dice {
    fn roll(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
}

fn frame(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_le_bytes()[..], b].concat()
}
fn unframe(b: &mut Vec<u8>) -> Option<Vec<u8>> {
    let n = u16::from_le_bytes([*b.first()?, *b.get(1)?]) as usize;
    (b.len() >= 2 + n).then(|| b.drain(..2 + n).skip(2).collect())
}
/// What the other side answers, behind the number of the question.
fn reply(q: &[u8]) -> Vec<u8> {
    q.iter().rev().copied().collect()
}

/// The other side and the way there.
struct Far1 {
    dice: Dice,
    open: bool,
    gone: bool,
    /// On the way to it, and on the way back.
    there: Vec<u8>,
    back: Vec<u8>,
    greeted: bool,
    opened: u32,
    closed: u32,
    /// It does not open, takes nothing, answers nothing.
    shut: bool,
    full: bool,
    silent: bool,
    questions: Vec<Vec<u8>>,
}
impl Far1 {
    fn new(seed: u64) -> Self {
        Far1 { dice: Dice(seed), open: false, gone: false, there: vec![], back: vec![], greeted: false, opened: 0, closed: 0, shut: false, full: false, silent: false, questions: vec![] }
    }
    fn works(&mut self) {
        while !self.silent {
            let Some(f) = unframe(&mut self.there) else { return };
            if !self.greeted {
                self.greeted = f.ends_with(SECRET);
                self.back.extend(frame(if self.greeted { b"welcome" } else { b"no" }));
            } else {
                self.back.extend(frame(&[&f[..1], &reply(&f[1..])].concat()));
                self.questions.push(f);
            }
        }
    }
}
impl Net for Far1 {
    fn open(&mut self) -> bool {
        self.opened += 1;
        (self.gone, self.greeted) = (false, false);
        self.there.clear();
        self.back.clear();
        true
    }
    fn is_open(&self) -> bool {
        !self.shut && !self.gone
    }
    fn is_gone(&self) -> bool {
        self.gone
    }
    fn send(&mut self, b: &[u8]) -> usize {
        let n = if self.full { 0 } else { self.dice.roll(b.len() + 1) };
        self.there.extend(&b[..n]);
        self.works();
        n
    }
    fn peek(&mut self, to: &mut [u8]) -> usize {
        let n = self.back.len().min(to.len());
        let n = if n == 0 { 0 } else { self.dice.roll(n + 1) };
        to[..n].copy_from_slice(&self.back[..n]);
        n
    }
    fn take(&mut self, n: usize) {
        self.back.drain(..n);
    }
    fn close(&mut self) {
        (self.open, self.gone) = (false, true);
        self.closed += 1;
    }
}

/// The library in the program.
struct Lib {
    out: Vec<u8>,
    come: Vec<u8>,
    up: bool,
    asked: bool,
    number: u8,
    reply: Option<Vec<u8>>,
    now: u64,
}
impl Far for Lib {
    fn open(setting: &[u8], random: &[u8; 32], now: u64) -> Result<Self, &'static str> {
        if setting.is_empty() {
            return Err("no password is set");
        }
        assert_eq!(random, &[9; 32]);
        Ok(Lib { out: frame(setting), come: vec![], up: false, asked: false, number: 0, reply: None, now })
    }
    fn received(&mut self, b: &[u8]) -> Result<(), &'static str> {
        self.come.extend(b);
        while let Some(f) = unframe(&mut self.come) {
            match (self.up, self.asked) {
                (false, _) if f == b"welcome" => self.up = true,
                (false, _) => return Err("the password is not accepted"),
                (true, true) if f.first() == Some(&self.number) => (self.asked, self.reply) = (false, Some(f[1..].to_vec())),
                _ => return Err("an answer that nobody asked for"),
            }
        }
        Ok(())
    }
    fn to_send(&self) -> &[u8] {
        &self.out
    }
    fn sent(&mut self, n: usize) {
        self.out.drain(..n);
    }
    fn ready(&self) -> bool {
        self.up && !self.asked && self.reply.is_none()
    }
    fn ask(&mut self, q: &[u8]) -> Result<(), &'static str> {
        assert!(self.ready());
        self.number = self.number.wrapping_add(1);
        self.out.extend(frame(&[&[self.number], q].concat()));
        self.asked = true;
        Ok(())
    }
    fn reply(&mut self, out: &mut [u8]) -> Option<usize> {
        let r = self.reply.take()?;
        out[..r.len()].copy_from_slice(&r);
        Some(r.len())
    }
    fn time(&self) -> Option<u64> {
        self.up.then_some(self.now + 3)
    }
}

/// An honest program that is now and then not called, and now and then falls over.
struct Honest {
    side: Side<Lib>,
    dice: Dice,
    not_now: usize,
    falls: usize,
    calls: Vec<u8>,
}
impl Honest {
    fn new(not_now: usize, falls: usize) -> Self {
        Honest { side: Side::new(), dice: Dice(77), not_now, falls, calls: vec![] }
    }
}
impl Program for Honest {
    fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> Called {
        if self.dice.roll(100) < self.not_now {
            return Called::NotNow;
        }
        if self.dice.roll(1000) < self.falls {
            self.side = Side::new();
            return Called::Failed;
        }
        self.calls.push(if cmd == CMD_ASK { 0 } else { input[0] });
        self.side.call(cmd, input, out).map_or(Called::Failed, Called::Said)
    }
}

struct Bench {
    w: W,
    ms: u64,
    clock: Option<u64>,
    random: Option<[u8; 32]>,
    setting: Vec<u8>,
    room: Vec<u8>,
    /// Who was told what, in this order.
    told: Vec<(u32, Option<Vec<u8>>)>,
}
impl Bench {
    fn new() -> Self {
        Bench { w: W::new(), ms: 0, clock: Some(CLOCK), random: Some([9; 32]), setting: SECRET.to_vec(), room: vec![0; 64], told: vec![] }
    }
    fn beat(&mut self, net: &mut impl Net, p: &mut impl Program) {
        let told = &mut self.told;
        let now = Now { ms: self.ms, clock: self.clock, random: self.random, setting: &self.setting, room: &mut self.room };
        self.w.beat(now, net, p, &mut |who, what| told.push((who, what.map(<[u8]>::to_vec))));
    }
    fn beats(&mut self, n: usize, net: &mut impl Net, p: &mut impl Program) {
        for _ in 0..n {
            self.beat(net, p);
            self.ms += 1;
        }
    }
}

#[test]
fn questions_go_out_and_each_gets_its_own_answer() {
    for seed in 1..40 {
        let (mut b, mut net, mut p) = (Bench::new(), Far1::new(seed), Honest::new(20, 0));
        let mut want = vec![];
        for n in 0..60u32 {
            let q: Vec<u8> = (0..n as u8 % 41).map(|i| i ^ n as u8).collect();
            while !b.w.line.ask(b.ms, n, &q) {
                b.beats(1, &mut net, &mut p);
            }
            want.push((n, Some(reply(&q))));
        }
        b.beats(400, &mut net, &mut p);
        assert_eq!(b.told, want, "{seed}");
        assert_eq!((net.opened, net.closed, b.w.why()), (1, 0, ""));
        assert_eq!(b.w.out, [0; OUT], "nothing of an answer or the password stays");
        assert_eq!(b.w.time(b.ms + 5000), b.w.time(b.ms).map(|t| t + 5));
        assert!(b.w.time(b.ms).unwrap() >= CLOCK + 3);
        assert!(b.room.iter().all(|x| *x == 0), "nothing stays behind in the buffer");
    }
}

/// The other side names its time once, and the program repeats that number with each answer. An hour later it is an hour later.
#[test]
fn the_time_of_the_other_side_goes_on_and_is_taken_once() {
    let (mut b, mut net, mut p) = (Bench::new(), Far1::new(5), Honest::new(0, 0));
    b.ms = 7_000;
    b.beats(200, &mut net, &mut p);
    let (time, opened, came) = b.w.new_time().unwrap();
    assert!(time == CLOCK + 3 && (7_000..came).contains(&opened) && came < b.ms, "{time} {opened} {came}");
    assert_eq!(b.w.new_time(), None);
    b.ms += 3_600_000;
    assert!(b.w.line.ask(b.ms, 1, b"x"));
    b.beats(200, &mut net, &mut p);
    assert_eq!(b.told.len(), 1);
    assert_eq!((b.w.time(came + 3_600_000), b.w.new_time()), (Some(CLOCK + 3 + 3_600), None));
    // another connection brings another one
    net.close();
    b.beats(5_000, &mut net, &mut p);
    assert!(b.w.new_time().is_some_and(|(_, o, c)| o > came && c > o));
    b.w.stop(&mut net, &mut |_, _| ());
    assert_eq!((b.w.time(b.ms), b.w.new_time()), (None, None));
}

#[test]
fn it_is_quiet_when_there_is_nothing_to_do() {
    let (mut b, mut net, mut p) = (Bench::new(), Far1::new(3), Honest::new(0, 0));
    b.beats(200, &mut net, &mut p);
    assert!(b.w.line.is_ready());
    let n = p.calls.len();
    b.beats(5000, &mut net, &mut p);
    assert_eq!(p.calls.len(), n, "the program is called only when something has happened");
    assert!(n < 30);
}

#[test]
fn whatever_goes_wrong_everybody_hears_something_once() {
    let (mut yes, mut no, mut opened) = (0, 0, 0);
    for seed in 1..60 {
        let (mut b, mut net, mut p) = (Bench::new(), Far1::new(seed), Honest::new(10, 8));
        let mut dice = Dice(seed * 7919);
        let (mut n, mut asked) = (0, BTreeMap::new());
        for _ in 0..3000 {
            if dice.roll(4) == 0 {
                let q: Vec<u8> = (0..dice.roll(41)).map(|_| dice.roll(256) as u8).collect();
                if b.w.line.ask(b.ms, n, &q) {
                    asked.insert(n, q);
                    n += 1;
                }
            }
            match dice.roll(600) {
                0 => net.gone = true,
                1 => net.full = true,
                2 => net.silent = true,
                3 => net.shut = true,
                4 => net.back.extend([0, 0]),
                5 => b.clock = None,
                6 => b.random = None,
                // and all is well again after a while
                7..20 => {
                    (net.full, net.silent, net.shut) = (false, false, false);
                    (b.clock, b.random) = (Some(CLOCK), Some([9; 32]));
                }
                _ => {}
            }
            b.beat(&mut net, &mut p);
            b.ms += dice.roll(200) as u64;
        }
        b.w.stop(&mut net, &mut |who, what| b.told.push((who, what.map(<[u8]>::to_vec))));
        let mut heard = BTreeMap::new();
        for (who, what) in &b.told {
            assert!(heard.insert(*who, what).is_none(), "{who} twice");
            match what {
                Some(a) => {
                    assert_eq!(*a, reply(&asked[who]), "{seed}: {who}");
                    yes += 1;
                }
                None => no += 1,
            }
        }
        assert_eq!(heard.len(), asked.len());
        opened += net.opened;
    }
    assert!(yes > 2000 && no > 500 && opened > 300, "{yes} {no} {opened}");
}

/// Says what it wants, and now and then what is right: else it would hardly ever get a question. The number is that of the open one.
struct Liar(Dice, u64);
impl Program for Liar {
    fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> Called {
        if cmd == CMD_ASK {
            self.1 = u64::from_le_bytes(input[8..16].try_into().unwrap());
        } else if input[0] == crate::appline::OPENED {
            self.1 = 0;
        }
        match self.0.roll(60) {
            0 => Called::NotNow,
            1 => Called::Failed,
            2 => Called::Said(OUT + 1 + self.0.roll(1000)),
            3 => {
                out.iter_mut().for_each(|b| *b = self.0.roll(256) as u8);
                Called::Said(self.0.roll(OUT + 1))
            }
            n => {
                let mut word = [b'x'; 30];
                word[3] = self.0.roll(256) as u8;
                let answer = n == 6 || self.1 != 0 && self.0.roll(3) == 0;
                let number = if n < 6 { self.0.roll(50) as u64 } else { self.1 };
                let free = self.1 == 0 || answer;
                if answer {
                    self.1 = 0;
                }
                let said = Said {
                    ready: n != 7 && free != (n == 8),
                    time: Some(self.0 .0),
                    answer: answer.then_some((number, &word[..self.0.roll(20)])),
                    send: &word[..self.0.roll(30)],
                    over: (n == 7).then_some("because"),
                };
                said.write(out).map_or(Called::Failed, Called::Said)
            }
        }
    }
}

#[test]
fn a_program_that_lies_hurts_only_itself() {
    let mut answers = 0;
    for seed in 1..60 {
        let (mut b, mut net, mut p) = (Bench::new(), Far1::new(seed), Liar(Dice(seed * 31), 0));
        let mut asked = 0;
        for _ in 0..4000 {
            asked += b.w.line.ask(b.ms, asked, &[7; 40]) as u32;
            b.beat(&mut net, &mut p);
            b.ms += 20;
            net.there.clear();
            assert!(b.w.why().len() <= MAX_REASON);
        }
        b.w.stop(&mut net, &mut |who, what| b.told.push((who, what.map(<[u8]>::to_vec))));
        answers += b.told.iter().filter(|t| t.1.is_some()).count();
        let mut who: Vec<u32> = b.told.iter().map(|t| t.0).collect();
        who.sort();
        assert_eq!(who, (0..asked).collect::<Vec<_>>(), "each of them once");
        // it cannot make the kernel open one connection after the other
        assert!(net.opened as u64 <= b.ms / PAUSE_MS + 1);
        assert!(net.questions.is_empty());
    }
    assert!(answers > 100);
}

fn up() -> (Bench, Far1, Honest) {
    let (mut b, mut net, mut p) = (Bench::new(), Far1::new(5), Honest::new(0, 0));
    b.beats(200, &mut net, &mut p);
    assert!(b.w.line.is_ready());
    (b, net, p)
}

#[test]
fn each_ending_has_its_reason_and_the_program_hears_of_it() {
    // what goes wrong, and how long until that is noticed
    type Wrong = fn(&mut Bench, &mut Far1);
    let all: [(&str, Wrong, u64); 6] = [
        ("the other side has ended it", |_, n| n.gone = true, 0),
        ("the time is not known any more", |b, _| b.clock = None, 0),
        ("no answer in time", |_, n| n.silent = true, ASK_MS),
        ("the other side takes nothing", |_, n| n.full = true, ASK_MS),
        ("an answer that nobody asked for", |_, n| n.back.extend([1, 0, 99]), 0),
        ("switched off", |b, n| b.w.stop(n, &mut |who, what| b.told.push((who, what.map(<[u8]>::to_vec)))), 0),
    ];
    for (why, wrong, after) in all {
        let (mut b, mut net, mut p) = up();
        assert!(b.w.line.ask(b.ms, 1, b"question"));
        if why != "the other side takes nothing" {
            wrong(&mut b, &mut net);
        } else {
            // the question itself is older than that, so it has to get out of the way
            b.w.line.given_up(u64::MAX);
            b.told.push((1, None));
            net.full = true;
            (b.w.from, b.w.to, b.w.stuck) = (9, 20, b.ms);
        }
        let t = b.ms;
        while net.closed == 0 {
            b.beats(1, &mut net, &mut p);
            assert!(b.ms < t + after + 100, "{why}");
        }
        assert!(b.ms >= t + after, "{why}: too early");
        assert_eq!(b.w.why(), why);
        assert!(b.w.out.iter().all(|x| *x == 0), "nothing of it stays");
        net = Far1::new(8);
        b.clock = Some(CLOCK);
        b.beats(PAUSE_MS as usize + 300, &mut net, &mut p);
        assert_eq!(p.calls.iter().filter(|c| **c == crate::appline::CLOSED).count(), 1, "{why}");
        let again = p.calls.iter().rposition(|c| *c == crate::appline::OPENED).unwrap();
        assert_eq!(p.calls[again - 1], crate::appline::CLOSED, "{why}: the last word about the one before");
        assert!(b.w.line.is_ready() && net.opened == 1, "{why}: it comes back");
        assert!(b.w.line.ask(b.ms, 2, b"another"));
        b.beats(200, &mut net, &mut p);
        let mut told = b.told.clone();
        told.sort();
        let first = told.iter().filter(|t| t.0 == 1).count();
        assert_eq!((first, told.last()), (1, Some(&(2, Some(b"rehtona".to_vec())))), "{why}");
    }
}

#[test]
fn what_keeps_it_from_opening() {
    let say = |b: &Bench| String::from(b.w.why());
    let (mut b, mut net, mut p) = (Bench::new(), Far1::new(5), Honest::new(0, 0));
    b.clock = None;
    b.beats(50, &mut net, &mut p);
    assert_eq!((say(&b).as_str(), net.opened), ("waits for the time", 0));
    (b.clock, b.random) = (Some(CLOCK), None);
    b.beats(50, &mut net, &mut p);
    assert_eq!((say(&b).as_str(), net.opened), ("waits for random numbers", 0));
    b.random = Some([9; 32]);
    net.shut = true;
    b.beats(OPEN_MS as usize + 2, &mut net, &mut p);
    assert_eq!((say(&b).as_str(), net.opened, net.closed), ("no answer in time", 1, 1));
    assert!(p.calls.is_empty(), "no connection, no word to the program");
    // a wrong password is the library's word for the owner, and it is not tried without a pause
    net.shut = false;
    b.setting = b"another one".to_vec();
    b.beats(20_000, &mut net, &mut p);
    assert_eq!(say(&b), "the password is not accepted");
    assert!((3..6).contains(&net.opened), "{}", net.opened);
    b.setting.clear();
    b.beats(20_000, &mut net, &mut p);
    assert_eq!(say(&b), "no password is set");
    // longer than what the program takes
    let (mut b, mut net) = (Bench::new(), Far1::new(5));
    b.setting = vec![1; 30];
    b.beats(200, &mut net, &mut p);
    assert_eq!((say(&b).as_str(), net.there.len()), ("the setting or the question is too long for the program", 0));
    // one that never gets ready
    let (mut b, mut net) = (Bench::new(), Far1::new(5));
    net.silent = true;
    b.beats(READY_MS as usize + 200, &mut net, &mut p);
    assert_eq!((say(&b).as_str(), net.closed), ("no answer in time", 1));
}

#[test]
fn what_is_longer_than_one_piece_goes_out_in_several() {
    let (mut b, mut net, mut p) = (Bench::new(), Far1::new(5), Honest::new(0, 0));
    b.room = vec![0; 300];
    b.setting = [&[b'x'; 200][..], SECRET].concat();
    b.beats(400, &mut net, &mut p);
    assert!(b.w.line.is_ready(), "the program is told that the first piece is gone, and gives the next");
    assert!(p.calls.iter().filter(|c| **c == crate::appline::TOOK).count() >= 3);
}

/// Takes one byte at a time.
struct Slow(Far1);
impl Net for Slow {
    fn open(&mut self) -> bool {
        self.0.open()
    }
    fn is_open(&self) -> bool {
        self.0.is_open()
    }
    fn is_gone(&self) -> bool {
        self.0.is_gone()
    }
    fn send(&mut self, _: &[u8]) -> usize {
        1
    }
    fn peek(&mut self, _: &mut [u8]) -> usize {
        0
    }
    fn take(&mut self, _: usize) {}
    fn close(&mut self) {
        self.0.close()
    }
}

#[test]
fn slow_is_not_stuck() {
    let (mut b, net, mut p) = up();
    let mut net = Slow(net);
    (b.w.from, b.w.to, b.w.stuck) = (9, 20, b.ms);
    for _ in 0..11 {
        b.ms += ASK_MS - 1;
        b.beat(&mut net, &mut p);
    }
    assert_eq!((b.w.from, net.0.closed), (b.w.to, 0));
}

#[test]
fn a_refused_connection_ends_at_once() {
    let (mut b, mut net, mut p) = (Bench::new(), Far1::new(5), Honest::new(0, 0));
    b.beats(1, &mut net, &mut p);
    (net.gone, net.shut) = (true, true);
    b.beats(1, &mut net, &mut p);
    assert_eq!((b.w.why(), net.opened, net.closed), ("nobody answers at the address", 1, 1));
}

#[test]
fn a_program_that_fell_over_knows_of_no_connection() {
    let (mut b, mut net, mut p) = up();
    assert!(b.w.line.ask(b.ms, 1, b"question"));
    p.falls = 1000;
    while net.closed == 0 {
        b.beats(1, &mut net, &mut p);
        assert!(b.ms < 60_000);
    }
    assert_eq!((b.w.why(), &b.told[..]), ("the connector failed", &[(1, None)][..]));
    (p.falls, p.calls) = (0, vec![]);
    b.beats(PAUSE_MS as usize + 300, &mut net, &mut p);
    assert_eq!(p.calls[0], crate::appline::OPENED, "the first word is about the new one");
}

#[test]
fn the_side_in_the_program_keeps_to_the_rules() {
    let mut out = [0; OUT];
    let mut side = Side::<Lib>::new();
    for (cmd, input) in [(CMD_LINE, &b""[..]), (CMD_LINE, &[2, 0, 0, 0, 0, 0, 0, 0, 0, 1]), (CMD_ASK, &[0; 15]), (CMD_ASK, &[1; 20]), (crate::appabi::CMD_PAGE, &[1; 20])] {
        assert_eq!(side.call(cmd, input, &mut out), None);
    }
    let mut b = [0; 64];
    let n = Told::Closed.write(1, &mut b).unwrap();
    let n = side.call(CMD_LINE, &b[..n], &mut out).unwrap();
    assert_eq!(Said::read(&out[..n]), Some(Said { ready: false, time: None, answer: None, send: &[], over: None }));
    // a second opening forgets the first one
    let n = Told::Opened { random: &[9; 32], setting: b"abc" }.write(1, &mut b).unwrap();
    for _ in 0..2 {
        let n = side.call(CMD_LINE, &b[..n], &mut out).unwrap();
        assert_eq!(Said::read(&out[..n]).unwrap().send, frame(b"abc"));
    }
    // after an error nothing is left of the connection
    let no = frame(b"no");
    let n = Told::Came(&no).write(1, &mut b).unwrap();
    let said = side.call(CMD_LINE, &b[..n], &mut out).unwrap();
    assert_eq!(Said::read(&out[..said]).unwrap().over, Some("the password is not accepted"));
    assert_eq!(side.call(CMD_LINE, &b[..n], &mut out), None);
    let n = Told::Opened { random: &[9; 32], setting: b"" }.write(1, &mut b).unwrap();
    let n = side.call(CMD_LINE, &b[..n], &mut out).unwrap();
    assert_eq!((out[0], &out[9..n]), (OVER, &b"no password is set"[..]));
}

#[test]
fn what_the_owner_enters_anew_is_tried_at_once() {
    // the other side is not there, so the pause has grown to minutes
    let (mut b, mut net, mut p) = (Bench::new(), Far1::new(5), Honest::new(0, 0));
    net.shut = true;
    while net.closed < 8 {
        b.beats(1, &mut net, &mut p);
        assert!(b.ms < 3_600_000);
    }
    b.beats(200, &mut net, &mut p);
    assert_eq!(net.opened, 8, "it waits");
    b.w.stop(&mut net, &mut |_, _| ());
    b.beats(3, &mut net, &mut p);
    assert_eq!(net.opened, 9, "the new one is tried at once");
    // and the pause behind it is the shortest again
    let t = b.ms;
    while net.opened < 10 {
        b.beats(1, &mut net, &mut p);
        assert!(b.ms < t + OPEN_MS + PAUSE_MS + 300);
    }
    // also when the connection stood: its end was no failure
    let (mut b, mut net, mut p) = up();
    b.w.stop(&mut net, &mut |_, _| ());
    assert_eq!((b.w.why(), b.w.time(b.ms)), ("switched off", None));
    b.beats(3, &mut net, &mut p);
    assert_eq!(net.opened, 2);
}
