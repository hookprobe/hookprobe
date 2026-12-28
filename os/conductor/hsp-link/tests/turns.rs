// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Several devices at a node with one request buffer: who gets it, and for how long.
use hsp_link::desk::{Desk, GAP_MS, TURN_MS};
use hsp_link::{Call, Error, Path, Server, ACK, FRAME_MAX, STREAM_MAX};

const ANSWER: u8 = 0xA5;
const HOLD_MS: i64 = 5_000;

/// The rule of the storage service on 2026-12-28 (`os/kernel/el0-stor/src/link.rs`): the first to ask holds the
/// buffer until its answer is acknowledged or it was silent for five seconds.
struct Before {
    servers: Vec<Server>,
    owner: Option<usize>,
    last: Vec<i64>,
    running: Option<(usize, i64)>,
    buf: Vec<u8>,
    run_ms: i64,
    answered: bool,
}
trait Node {
    fn frame(&mut self, i: usize, now: i64, f: &[u8], out: &mut Vec<(usize, Vec<u8>)>);
    fn tick(&mut self, now: i64, out: &mut Vec<(usize, Vec<u8>)>);
}
impl Before {
    fn new(n: usize, run_ms: i64) -> Before {
        Before { servers: vec![Server::new(); n], owner: None, last: vec![0; n], running: None, buf: vec![0; STREAM_MAX], run_ms, answered: false }
    }
}
impl Node for Before {
    fn frame(&mut self, i: usize, now: i64, f: &[u8], out: &mut Vec<(usize, Vec<u8>)>) {
        if self.owner.is_some_and(|o| o != i) {
            return;
        }
        self.last[i] = now;
        let mut reply = [0u8; ACK];
        let Ok(t) = self.servers[i].receive(now, f, &mut self.buf, &mut reply) else { return };
        if t.reply_len > 0 {
            out.push((i, reply[..t.reply_len].to_vec()));
            self.owner = Some(i);
        }
        if t.whole.is_some() {
            self.answered = false;
            // The engine is busy with this session's older command: the newer one waits, and is run after it.
            if self.running.is_none() {
                self.running = Some((i, now + self.run_ms));
            }
        }
    }
    fn tick(&mut self, now: i64, out: &mut Vec<(usize, Vec<u8>)>) {
        if let Some((i, _)) = self.running.filter(|r| now >= r.1) {
            self.running = None;
            self.last[i] = now;
            self.buf[..40].fill(ANSWER);
            self.answered = self.servers[i].answer(40, 40).is_ok();
        }
        let Some(i) = self.owner else { return };
        if self.running.is_none() && now >= self.last[i] + HOLD_MS {
            self.servers[i] = Server::new();
            self.owner = None;
            return;
        }
        let mut f = [0u8; FRAME_MAX];
        while let Ok(Some(n)) = self.servers[i].poll(now, &self.buf, &mut f) {
            out.push((i, f[..n].to_vec()));
        }
        if self.answered && self.servers[i].deadline().is_none() {
            self.answered = false;
            self.owner = None;
        }
    }
}

/// The node with [`Desk`].
struct Now {
    desk: Desk<8>,
    running: Option<(usize, i64)>,
    buf: Vec<u8>,
    run_ms: i64,
    /// Every request that ran: the session and its bytes.
    ran: Vec<(usize, Vec<u8>)>,
}
impl Now {
    fn new(run_ms: i64) -> Now {
        Now { desk: Desk::new(), running: None, buf: vec![0; STREAM_MAX], run_ms, ran: vec![] }
    }
}
impl Node for Now {
    fn frame(&mut self, i: usize, now: i64, f: &[u8], out: &mut Vec<(usize, Vec<u8>)>) {
        let mut reply = [0u8; ACK];
        let Ok(t) = self.desk.receive(i, now, f, &mut self.buf, &mut reply) else { return };
        if t.reply_len > 0 {
            out.push((i, reply[..t.reply_len].to_vec()));
        }
        if let Some((_, total)) = t.whole {
            assert!(self.running.is_none(), "one command at a time");
            self.ran.push((i, self.buf[..total].to_vec()));
            self.running = Some((i, now + self.run_ms));
        }
    }
    fn tick(&mut self, now: i64, out: &mut Vec<(usize, Vec<u8>)>) {
        if let Some((i, _)) = self.running.filter(|r| now >= r.1) {
            self.running = None;
            self.buf[..40].fill(ANSWER);
            let _ = self.desk.answer(i, now, 40, 40);
        }
        let mut f = [0u8; FRAME_MAX];
        while let Some((i, n)) = self.desk.poll(now, &self.buf, &mut f) {
            out.push((i, f[..n].to_vec()));
        }
        assert!(self.desk.deadline().is_none_or(|d| d > now), "nothing is left to do now");
    }
}

/// What a device does.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Does {
    /// One request of 64 parts after another, without a pause.
    Uploads,
    /// The same, with so many milliseconds between an answer and the next request.
    Works(i64),
    /// Sends the first part of a request, and again every so many milliseconds.
    Repeats(i64),
    /// One new part of 64 every so many milliseconds.
    Trickles(i64),
    /// Whole requests one after another, and never an acknowledgement of an answer.
    NeverAcknowledges,
    /// Bytes that are no frame, every so many milliseconds, after one good part.
    Noise(i64),
    /// Begins a newer request every so many milliseconds and sends only its first three parts.
    Restarts(i64),
}

#[derive(Default, Debug)]
struct Did {
    done: usize,
    gave_up: usize,
    /// The longest time from a request's start to its answer, or to giving up.
    longest: i64,
}

fn request(i: usize, exchange: u32) -> Vec<u8> {
    (0..STREAM_MAX).map(|b| (b as u32).wrapping_mul(31).wrapping_add(exchange * 7 + i as u32) as u8).collect()
}

/// `seconds` of the devices at one node, 2 ms away, `lost` of every 100 datagrams lost each way.
fn play(node: &mut dyn Node, devices: &[Does], seconds: i64, lost: u32) -> Vec<Did> {
    let mut did: Vec<Did> = devices.iter().map(|_| Did::default()).collect();
    let mut calls: Vec<Option<(Call, i64, Vec<u8>)>> = devices.iter().map(|_| None).collect();
    let mut paths = vec![Path::new(); devices.len()];
    let mut exchange = vec![0u32; devices.len()];
    let mut next = vec![0; devices.len()];
    let (mut up, mut down) = (std::collections::VecDeque::new(), std::collections::VecDeque::new());
    let (mut seed, mut answer) = (99u32, vec![0u8; STREAM_MAX]);
    let mut loses = move || {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 16) % 100 < lost
    };
    for now in 0..seconds * 1000 {
        while up.front().is_some_and(|(at, _, _): &(i64, usize, Vec<u8>)| *at <= now) {
            let (_, i, f) = up.pop_front().unwrap();
            let mut out = vec![];
            node.frame(i, now, &f, &mut out);
            down.extend(out.into_iter().filter(|_| !loses()).map(|(i, f)| (now + 2, i, f)));
        }
        let mut out = vec![];
        node.tick(now, &mut out);
        down.extend(out.into_iter().filter(|_| !loses()).map(|(i, f)| (now + 2, i, f)));
        let mut send = |i: usize, f: Vec<u8>| {
            if !loses() {
                up.push_back((now + 2, i, f));
            }
        };
        while down.front().is_some_and(|(at, _, _): &(i64, usize, Vec<u8>)| *at <= now) {
            let (_, i, f) = down.pop_front().unwrap();
            let Some((call, since, _)) = &mut calls[i] else { continue };
            let mut reply = [0u8; ACK];
            let Ok(t) = call.receive(now, &f, &mut answer, &mut reply) else { continue };
            if t.reply_len > 0 && devices[i] != Does::NeverAcknowledges {
                send(i, reply[..t.reply_len].to_vec());
            }
            if let Some((_, total)) = t.whole {
                assert!(answer[..total].iter().all(|b| *b == ANSWER));
                did[i].done += 1;
                did[i].longest = did[i].longest.max(now - *since);
                paths[i] = call.path();
                calls[i] = None;
                next[i] = now + if let Does::Works(pause) = devices[i] { pause } else { 0 };
            }
        }
        for (i, d) in devices.iter().enumerate() {
            // A device that means harm is there first; the others come 50 ms later, one after another.
            let first = 50 * i as i64;
            if now < first {
                continue;
            }
            let part = |index: u8, exchange: u32| {
                let mut f = vec![1];
                f.extend(exchange.to_le_bytes());
                f.extend([index, 64, 100, 0]);
                f.extend([index; hsp_link::PART]);
                f
            };
            match *d {
                Does::Repeats(every) => {
                    if (now - first) % every == 0 {
                        send(i, part(0, 1));
                    }
                }
                Does::Trickles(every) => {
                    if (now - first) % every == 0 {
                        let n = ((now - first) / every) as u32;
                        send(i, part((n % 63) as u8, 1 + n / 63));
                    }
                }
                Does::Restarts(every) => {
                    if (now - first) % every == 0 {
                        (0..3).for_each(|n| send(i, part(n, 1 + ((now - first) / every) as u32)));
                    }
                }
                Does::Noise(every) => {
                    if (now - first) % every == 0 {
                        send(i, if now == first { part(0, 1) } else { vec![9; 20] });
                    }
                }
                Does::Uploads | Does::Works(_) | Does::NeverAcknowledges => {
                    if calls[i].is_none() && now < next[i] {
                        continue;
                    }
                    if calls[i].is_none() {
                        exchange[i] += 1;
                        calls[i] = Some((Call::new(exchange[i], 100, STREAM_MAX, paths[i]).unwrap(), now, request(i, exchange[i])));
                    }
                    let (call, since, req) = calls[i].as_mut().unwrap();
                    let mut f = [0u8; FRAME_MAX];
                    loop {
                        match call.poll(now, req, &mut f) {
                            Ok(Some(n)) => send(i, f[..n].to_vec()),
                            Ok(None) => break,
                            Err(_) => {
                                did[i].gave_up += 1;
                                did[i].longest = did[i].longest.max(now - *since);
                                paths[i] = call.path();
                                calls[i] = None;
                                break;
                            }
                        }
                    }
                    // As `remote` does: an answer that does not come for 30 s is given up on.
                    if calls[i].as_ref().is_some_and(|c| now - c.1 > 45_000) {
                        did[i].gave_up += 1;
                        did[i].longest = did[i].longest.max(now - calls[i].as_ref().unwrap().1);
                        calls[i] = None;
                    }
                }
            }
        }
    }
    did
}

use Does::*;

/// Why the desk exists: with the rule before it, one device in the way is enough, and an honest one will do.
#[test]
fn the_rule_before_let_one_device_keep_the_node() {
    for first in [Uploads, Repeats(4_000), Noise(4_000), NeverAcknowledges] {
        let did = play(&mut Before::new(8, 20), &[first, Uploads], 60, 0);
        assert!(did[1].done == 0 && did[1].gave_up >= 2, "{did:?}");
    }
}

#[test]
fn devices_that_upload_share_the_node() {
    let alone = play(&mut Now::new(20), &[Uploads], 60, 0)[0].done;
    assert_eq!(alone, play(&mut Before::new(8, 20), &[Uploads], 60, 0)[0].done, "a device alone loses nothing");
    for n in [2, 3, 8] {
        let did = play(&mut Now::new(20), &vec![Uploads; n], 60, 0);
        println!("{n}: alone {alone}, {did:?}");
        let (least, most) = (did.iter().map(|d| d.done).min().unwrap(), did.iter().map(|d| d.done).max().unwrap());
        assert!(most - least <= most / 20, "even shares: {did:?}");
        assert!(did.iter().map(|d| d.done).sum::<usize>() * 100 >= alone * 80, "a change of turn costs little: {did:?}");
        assert!(did.iter().all(|d| d.gave_up == 0 && d.longest < 40 * n as i64), "{did:?}");
    }
}

#[test]
fn a_device_that_means_harm_costs_the_others_seconds_and_not_the_node() {
    // The worst is a device that moves just enough to keep its ten seconds, then rests ten: half the node's time.
    // Without it each of the two has about 1,070 in a minute.
    for bad in [Repeats(4_000), Repeats(100), Trickles(4_000), Trickles(1_000), Noise(4_000), Noise(10), Restarts(300), Restarts(1_500), NeverAcknowledges] {
        let did = play(&mut Now::new(20), &[bad, Uploads, Uploads], 60, 0);
        println!("{did:?}");
        for d in &did[1..] {
            assert!(d.done >= 500 && d.gave_up == 0 && d.longest <= TURN_MS + 1_000, "{did:?}");
        }
    }
    // One device at work, with the pause between requests that a real one has: the buffer is free for that long
    // after each of its turns, and who is in the way does not get it every time.
    let alone = play(&mut Now::new(20), &[Works(30)], 60, 0)[0].done;
    for bad in [Repeats(100), Trickles(1_000), Noise(10), Restarts(300), Restarts(1_500), NeverAcknowledges] {
        let did = play(&mut Now::new(20), &[bad, Works(30)], 60, 0);
        println!("alone {alone}, beside {bad:?}: {did:?}");
        assert!(did[1].done * 100 >= alone * 45 && did[1].gave_up == 0 && did[1].longest <= TURN_MS + 1_000, "{did:?}");
    }
    // Seven of eight sessions stand in the way: slow, and never shut out.
    let did = play(&mut Now::new(20), &[vec![Repeats(1_000); 7], vec![Uploads]].concat(), 120, 0);
    println!("{:?}", did[7]);
    assert!(did[7].done >= 6 && did[7].gave_up == 0, "{:?}", did[7]);
}

#[test]
fn requests_stay_whole_under_loss_and_slow_commands() {
    for (lost, run_ms) in [(2, 20), (10, 20), (25, 5), (5, 3_000)] {
        let mut node = Now::new(run_ms);
        let did = play(&mut node, &[Uploads, Uploads, NeverAcknowledges], 60, lost);
        println!("{lost} % lost, {run_ms} ms: {did:?}");
        assert!(did.iter().all(|d| d.done >= 3), "{did:?}");
        // What ran is what a device sent, whole: no byte of another's request, or of an answer.
        for (i, got) in &node.ran {
            assert!((1..=did[*i].done as u32 + did[*i].gave_up as u32 + 1).any(|e| *got == request(*i, e)), "device {i}");
        }
    }
}

fn parts(exchange: u32, fill: u8, count: u8) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut f = vec![1];
            f.extend(exchange.to_le_bytes());
            f.extend([i, count, 10, 0]);
            f.extend([fill; hsp_link::PART]);
            f
        })
        .collect()
}

/// A device gives up on a command that still runs, and begins the next. The old answer is written to the buffer
/// before the new request may enter it, and the new one is not answered with it.
#[test]
fn a_newer_request_waits_until_the_command_before_it_ran() {
    let (mut desk, mut buf, mut reply, mut out) = (Desk::<2>::new(), vec![0u8; STREAM_MAX], [0u8; ACK], [0u8; FRAME_MAX]);
    let whole = parts(1, 1, 2).iter().filter_map(|f| desk.receive(0, 0, f, &mut buf, &mut reply).unwrap().whole).next();
    assert_eq!(whole, Some((10, 2 * hsp_link::PART)));
    for f in parts(2, 2, 2) {
        assert_eq!(desk.receive(0, 10, &f, &mut buf, &mut reply), Err(Error::Busy));
    }
    assert!(buf[..2 * hsp_link::PART].iter().all(|b| *b == 1), "the running command's request is untouched");
    // A repeat of the running request is acknowledged as before.
    assert_eq!(desk.receive(0, 11, &parts(1, 1, 2)[0], &mut buf, &mut reply).unwrap().reply_len, ACK);
    buf[..40].fill(ANSWER);
    desk.answer(0, 20, 40, 40).unwrap();
    assert!(matches!(desk.poll(20, &buf, &mut out), Some((0, _))));
    // Now the newer one takes the turn, and the old answer is not sent again.
    let whole = parts(2, 2, 2).iter().filter_map(|f| desk.receive(0, 30, f, &mut buf, &mut reply).unwrap().whole).next();
    assert!(whole.is_some() && buf[..2 * hsp_link::PART].iter().all(|b| *b == 2));
    assert_eq!(desk.poll(5_000, &buf, &mut out), None);
}

/// A session ends while its command runs and its number goes to another device: that one never sees the answer.
#[test]
fn an_ended_sessions_answer_goes_to_nobody() {
    let (mut desk, mut buf, mut reply, mut out) = (Desk::<2>::new(), vec![0u8; STREAM_MAX], [0u8; ACK], [0u8; FRAME_MAX]);
    desk.receive(0, 0, &parts(7, 1, 1)[0], &mut buf, &mut reply).unwrap().whole.unwrap();
    desk.ended(0);
    // The buffer is still the command's. The new session waits for it, by its own exchange number.
    assert_eq!(desk.receive(0, 5, &parts(1, 2, 1)[0], &mut buf, &mut reply), Err(Error::Busy));
    assert_eq!(desk.poll(5, &buf, &mut out), None);
    assert_eq!(desk.answer(0, 9, 40, 40), Err(Error::Old));
    assert_eq!((desk.holder(), desk.poll(9, &buf, &mut out)), (None, None));
    assert!(desk.receive(0, 10, &parts(1, 2, 1)[0], &mut buf, &mut reply).unwrap().whole.is_some());
    // Numbers out of range, and an answer to nothing, are refused.
    assert!(desk.receive(2, 10, &parts(1, 2, 1)[0], &mut buf, &mut reply).is_err() && desk.answer(1, 10, 1, 1).is_err());
    desk.ended(2);
}

/// Any frames, times and calls in any order: never a panic, never two commands at once, never more than one
/// frame's answer to a frame, and an honest device is served afterwards.
#[test]
fn any_order_of_calls_is_safe() {
    for seed in 1..200u64 {
        let mut x = seed;
        let mut any = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let (mut desk, mut buf, mut reply, mut out) = (Desk::<4>::new(), vec![0u8; STREAM_MAX], [0u8; ACK], [0u8; FRAME_MAX]);
        let (mut now, mut running) = (0i64, None);
        for _ in 0..2_000 {
            now += [0, 1, 30, 1_500][any(4) as usize];
            let who = any(5) as usize;
            match any(10) {
                0 => {
                    desk.ended(who);
                }
                1 | 2 => {
                    if let Some(i) = running.take() {
                        let _ = desk.answer(i, now, any(50) as usize, any(STREAM_MAX as u64 + 2) as usize);
                    } else {
                        assert!(desk.answer(who, now, 1, 1).is_err());
                    }
                }
                3 => {
                    let mut f = vec![4];
                    f.extend((any(6) as u32).to_le_bytes());
                    f.extend((any(4) * (u64::MAX / 3)).to_le_bytes());
                    let _ = desk.receive(who, now, &f, &mut buf, &mut reply);
                }
                _ => {
                    let count = 1 + any(3) as u8;
                    let mut f = parts(any(6) as u32, 0, count).swap_remove(any(u64::from(count)) as usize);
                    if any(8) == 0 {
                        let at = any(9) as usize;
                        f[at] = any(256) as u8;
                    }
                    if desk.receive(who, now, &f, &mut buf, &mut reply).is_ok_and(|t| t.whole.is_some()) {
                        assert!(running.replace(who).is_none(), "one command at a time");
                    }
                }
            }
            let mut sent = 0;
            while desk.poll(now, &buf, &mut out).is_some() {
                sent += 1;
                assert!(sent <= 2 * hsp_link::PARTS, "poll comes to an end");
            }
            assert!(desk.deadline().is_none_or(|d| d > now) && desk.waiting() <= 4);
        }
        if let Some(i) = running {
            let _ = desk.answer(i, now, 1, 1);
        }
        // An honest device in a new session.
        desk.ended(3);
        now += 60_000;
        let served = (0..200).any(|_| {
            now += 250;
            while desk.poll(now, &buf, &mut out).is_some() {}
            desk.receive(3, now, &parts(1, 0, 1)[0], &mut buf, &mut reply).is_ok_and(|t| t.whole.is_some())
        });
        assert!(served, "seed {seed}");
    }
}

/// The call of a node whose turn it is now: the device sends every part again at once, its deadline says so, and
/// it takes only so many calls for one message.
#[test]
fn a_called_device_sends_from_the_first_part_at_once() {
    let (req, mut f, mut reply) = (request(0, 1), [0u8; FRAME_MAX], [0u8; ACK]);
    let mut call = Call::new(1, 100, 5 * hsp_link::PART, Path::new()).unwrap();
    let ack = |held: u64| {
        let mut a = vec![2, 1, 0, 0, 0];
        a.extend(held.to_le_bytes());
        a
    };
    let sent = |call: &mut Call, now: i64, f: &mut [u8]| std::iter::from_fn(|| call.poll(now, &req, f).unwrap()).count();
    // Before it sent anything a call means nothing.
    call.receive(0, &ack(0), &mut [], &mut reply).unwrap();
    assert_eq!(sent(&mut call, 0, &mut f), 5);
    // Three were held, then the node took its buffer back: all five again, long before the timer.
    call.receive(4, &ack(0b111), &mut [], &mut reply).unwrap();
    for n in 1..12 {
        call.receive(10 * n, &ack(0), &mut [], &mut reply).unwrap();
        let due = call.deadline().unwrap();
        assert_eq!(sent(&mut call, 10 * n, &mut f), if n <= 8 { 5 } else { 0 }, "call {n}");
        assert!(n > 8 || due <= 10 * n + 1);
    }
    // Once every part is held, a call is late and changes nothing.
    call.receive(200, &ack(0b11111), &mut [], &mut reply).unwrap();
    call.receive(201, &ack(0), &mut [], &mut reply).unwrap();
    assert_eq!((sent(&mut call, 201, &mut f), call.deadline()), (0, None));
}

/// A called device that does not come keeps the buffer free for a second, not longer; then the next is called.
#[test]
fn a_called_device_that_does_not_come_is_passed_over() {
    let (mut desk, mut buf, mut reply, mut out) = (Desk::<3>::new(), vec![0u8; STREAM_MAX], [0u8; ACK], [0u8; FRAME_MAX]);
    desk.receive(0, 0, &parts(1, 1, 1)[0], &mut buf, &mut reply).unwrap().whole.unwrap();
    for (who, at) in [(1, 1), (2, 2)] {
        assert_eq!(desk.receive(who, at, &parts(9, 1, 1)[0], &mut buf, &mut reply), Err(Error::Busy));
    }
    desk.ended(0);
    let _ = desk.answer(0, 10, 1, 1);
    // The call is the acknowledgement of request 9 that names no part.
    assert_eq!(desk.poll(10, &buf, &mut out), Some((1, ACK)));
    assert_eq!(out[..ACK], [2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!((desk.poll(1_009, &buf, &mut out), desk.deadline()), (None, Some(1_010)));
    assert_eq!(desk.poll(1_010, &buf, &mut out), Some((2, ACK)));
    assert!(desk.receive(2, 1_020, &parts(9, 1, 1)[0], &mut buf, &mut reply).unwrap().whole.is_some());
}

/// A session that left a request unfinished gets a free buffer once nobody had it for a while, and is called
/// then, at a time the caller is told.
#[test]
fn a_resting_session_is_called_when_nobody_else_wants_the_node() {
    let (mut desk, mut buf, mut out) = (Desk::<2>::new(), vec![0u8; STREAM_MAX], [0u8; FRAME_MAX]);
    desk.receive(0, 1_000, &parts(1, 1, 3)[0], &mut buf, &mut out).unwrap();
    // A newer request with the first unfinished: from now on it rests, and its part is noted and dropped.
    assert_eq!(desk.receive(0, 1_100, &parts(2, 2, 3)[0], &mut buf, &mut out).err(), Some(Error::Busy));
    assert!(desk.poll(1_100, &buf, &mut out).is_none() && desk.holder().is_none());
    assert_eq!(desk.deadline(), Some(1_100 + GAP_MS));
    // The other asks and is served at once.
    desk.receive(1, 1_200, &parts(1, 3, 2)[0], &mut buf, &mut out).unwrap();
    assert_eq!(desk.holder(), Some(1));
    desk.ended(1);
    let (who, _) = desk.poll(1_100 + GAP_MS, &buf, &mut out).unwrap();
    assert_eq!(who, 0);
    for p in &parts(2, 2, 3)[..2] {
        assert!(desk.receive(0, 1_360, p, &mut buf, &mut out).unwrap().whole.is_none());
    }
    assert!(desk.receive(0, 1_361, &parts(2, 2, 3)[2], &mut buf, &mut out).unwrap().whole.is_some());
}
