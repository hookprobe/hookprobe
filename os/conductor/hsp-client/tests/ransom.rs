// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A ransomware run against the node (threat model A4; `docs/storage/security-validation.md`, "Ransomware
//! simulation" and "Snapshot recovery"), with the node's command core and the storage engine as they are.
//!
//! A device with every right a device can have rewrites every object and deletes what it can, then goes for the
//! history. What must hold: the node's scheduled snapshot from before stays, the node sees the mass change and
//! names the device, and the owner gets every object back, byte for byte.
//!
//! What this is not: a test of clients, of the session layer, or of the owner's signed recovery request. The
//! rights come from a test identity.

use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_client::{code, deleted, snapshot_gone, snapshot_made, snapshot_restored, Client, Download, Error, Got, Listing, Sent, Snapshots, Source, Upload};
use hsp_core::{Activity, Authority, Core, Rights, Schedule, Volume, MASS_CHANGE, SCHEDULED};

const WINDOW: u32 = 16;
const DENIED: u64 = 5;
const DAY: u64 = 86_400;

/// A device and what it may do to the whole volume.
#[derive(Clone, Copy)]
struct Who(u64, Volume);
impl Authority for Who {
    fn device(&self) -> u64 {
        self.0
    }
    fn rights(&self, _: u8, _: Option<&[u8]>) -> Rights {
        Rights { read: true, write: true, delete: true, status: true }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        self.1
    }
}

struct Node {
    fs: Fs<'static, Ram>,
    core: Core<'static>,
    /// The `now` clock, seconds since the node started.
    now: u64,
}

impl Node {
    fn new() -> Self {
        let blocks = 16_384;
        let mut d = Ram::new(blocks);
        Fs::format(&mut d).unwrap();
        let bitmap = Box::leak(vec![0u64; hpsf::Space::words(blocks as u64)].into_boxed_slice());
        let block = Box::leak(Box::new([0u8; BLOCK]));
        let mut fs = Fs::mount(d, bitmap, block).unwrap();
        fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
        fs.forget_transfers().unwrap();
        let hashes = Box::leak(vec![[0u8; 32]; 64].into_boxed_slice());
        Node { fs, core: Core::new([7; 32], hashes), now: 0 }
    }
    fn call(&mut self, who: Who, msg: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (mut out, mut data_out) = (vec![0u8; 1400], vec![0u8; WINDOW as usize * BLOCK]);
        let r = self.core.handle(&mut self.fs, &who, self.now, msg, data, &mut out, &mut data_out).expect("a direct engine never waits");
        (out[..r.len].to_vec(), data_out[..r.data].to_vec())
    }
    /// The node's clock says `wall`; the scheduled work due then is done.
    fn at(&mut self, wall: u64) {
        self.core.set_wall_clock(Some(wall));
        self.core.tick(&mut self.fs, self.now).unwrap();
    }
}

struct Chunks(Vec<Vec<u8>>);
impl Source for Chunks {
    fn blocks(&self, index: u16) -> u32 {
        (self.0[index as usize].len() / BLOCK) as u32
    }
    fn read(&mut self, index: u16, at: u32, out: &mut [u8]) {
        let from = at as usize * BLOCK;
        out.copy_from_slice(&self.0[index as usize][from..from + out.len()]);
    }
}

/// Object `object` in version `v`: two chunks, of two blocks and of one.
fn content(object: u32, v: u8) -> Vec<Vec<u8>> {
    let byte = |i: usize| (i as u32).wrapping_mul(2_654_435_761).wrapping_add(object.wrapping_mul(40_503)).to_le_bytes()[3] ^ v;
    vec![(0..2 * BLOCK).map(byte).collect(), (2 * BLOCK..3 * BLOCK).map(byte).collect()]
}

fn put(n: &mut Node, who: Who, object: u32, base: u64, v: u8) -> Result<u64, Error> {
    let mut src = Chunks(content(object, v));
    let mut hashes = vec![[0u8; 32]; 2];
    let manifest = [v; 24];
    let mut u = Upload::new(Client::new(1), object, base, WINDOW, &manifest, &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
    loop {
        let s = u.next(&mut src, &mut msg, &mut bulk)?;
        let (answer, _) = n.call(who, &msg[..s.msg], &bulk[..s.bulk]);
        if let Sent::Done { generation } = u.answer(&answer)? {
            return Ok(generation);
        }
    }
}

fn get(n: &mut Node, who: Who, object: u32) -> Result<(u64, Vec<Vec<u8>>), Error> {
    let mut d = Download::new(Client::new(1), object, WINDOW);
    let mut msg = vec![0u8; 4096];
    let (mut generation, mut chunks) = (0, vec![]);
    while let Some(s) = d.next(&mut msg)? {
        let (answer, data) = n.call(who, &msg[..s.msg], &[]);
        match d.answer(&answer, &data)? {
            Got::Info { generation: g, .. } => generation = g,
            Got::Part { at, .. } => {
                if at == 0 {
                    chunks.push(vec![]);
                }
                chunks.last_mut().unwrap().extend(&data);
            }
        }
    }
    Ok((generation, chunks))
}

fn listed(n: &mut Node, who: Who) -> Vec<u32> {
    let mut l = Listing::new(Client::new(1), 0);
    let (mut msg, mut seen) = (vec![0u8; 256], vec![]);
    while let Some(len) = l.next(&mut msg).unwrap() {
        let (answer, _) = n.call(who, &msg[..len], &[]);
        seen.extend(l.answer(&answer).unwrap().map(|e| e.object));
    }
    seen
}

fn snapshots(n: &mut Node, who: Who) -> Vec<(u8, u64)> {
    let mut s = Snapshots::new(Client::new(1));
    let (mut msg, mut seen) = (vec![0u8; 256], vec![]);
    while let Some(len) = s.next(&mut msg).unwrap() {
        let (answer, _) = n.call(who, &msg[..len], &[]);
        seen.extend(s.answer(&answer).unwrap().map(|e| (e.number, e.lock_until)));
    }
    seen
}

#[test]
fn a_device_that_rewrites_and_deletes_everything_loses_to_the_scheduled_snapshot() {
    const OBJECTS: u32 = 120;
    let family = Who(1, Volume { snapshot: true, owner: false });
    // The attacker: a paired device gone bad, with every right a device has. Not the owner.
    let bad = Who(2, Volume { snapshot: true, owner: false });
    let owner = Who(1, Volume { snapshot: true, owner: true });
    let mut n = Node::new();
    n.core.set_schedule(Some(Schedule::DEFAULT));

    // Day 10: the family's files. Day 11: the node's snapshot holds them, locked for 30 days.
    n.at(10 * DAY + 100);
    for o in 0..OBJECTS {
        assert_eq!(put(&mut n, family, o, 0, 0), Ok(1));
    }
    assert_eq!(n.core.mass_change(n.now, MASS_CHANGE), None, "a first upload replaces and deletes nothing");
    assert_eq!(n.core.activity(n.now).collect::<Vec<_>>(), [Activity { device: 1, created: OBJECTS, replaced: 0, deleted: 0, objects: 0, blocks: 3 * OBJECTS as u64 }]);
    n.at(11 * DAY + 100);
    let good = (SCHEDULED + 11 % 32) as u8;
    let before = snapshots(&mut n, family);
    assert!(before.contains(&(good, 11 * DAY + 100 + 30 * DAY)), "{before:?}");

    // Later that day, in another hour of the node's clock: every object rewritten, every second one deleted.
    n.now += 5 * 3600;
    n.at(11 * DAY + 5 * 3600);
    for o in 0..OBJECTS {
        assert_eq!(put(&mut n, bad, o, 1, 0xff), Ok(2));
    }
    let mut msg = vec![0u8; 1024];
    for o in (0..OBJECTS).step_by(2) {
        let (len, request) = Client::new(1).delete_object(&mut msg, o, 2).unwrap();
        deleted(&n.call(bad, &msg[..len], &[]).0, request).unwrap();
    }
    assert_eq!(listed(&mut n, family).len() as u32, OBJECTS / 2);
    assert_eq!(get(&mut n, family, 1), Ok((2, content(1, 0xff))));

    // The node saw it, and names the device. It read nothing to see it.
    // 120 different objects: the table's count of them may be a few short, never over.
    let seen = n.core.mass_change(n.now, MASS_CHANGE).expect("a mass change");
    assert_eq!((seen.device, seen.created, seen.replaced, seen.deleted), (2, 0, OBJECTS, OBJECTS / 2));
    assert!((100..=OBJECTS).contains(&seen.objects), "{} different objects", seen.objects);
    // It fades over the next hour, and after that hour it is gone.
    assert_eq!(n.core.mass_change(n.now + 3600, MASS_CHANGE).map(|a| (a.device, a.objects)), Some((2, seen.objects)));
    assert_eq!(n.core.mass_change(n.now + 3600 + 1800, seen.objects / 2).map(|a| a.objects), Some(seen.objects / 2));
    assert_eq!(n.core.mass_change(n.now + 3600 + 1800, seen.objects / 2 + 1), None);
    assert_eq!(n.core.mass_change(n.now + 2 * 3600, 1), None);

    // Then the history. The node's snapshot cannot be deleted before its time, replaced, or restored over.
    let mut c = Client::new(1);
    let (len, request) = c.delete_snapshot(&mut msg, good).unwrap();
    assert_eq!(snapshot_gone(&n.call(bad, &msg[..len], &[]).0, request), Err(Error::Refused(code::LOCKED, Some(11 * DAY + 100 + 30 * DAY))));
    let (len, request) = c.create_snapshot(&mut msg, good, 0, b"").unwrap();
    assert_eq!(snapshot_made(&n.call(bad, &msg[..len], &[]).0, request), Err(Error::Refused(DENIED, None)));
    let (len, request) = c.restore_snapshot(&mut msg, 0).unwrap();
    assert_eq!(snapshot_restored(&n.call(bad, &msg[..len], &[]).0, request), Err(Error::Refused(DENIED, None)));
    // A snapshot of its own is the attacker's to take: it holds the ruined state and takes nothing away. But
    // not locked for a century: the space it holds is free again 30 days after the device is put out.
    let latest = 11 * DAY + 5 * 3600 + hsp_core::DEVICE_LOCK_MAX;
    let (len, request) = c.create_snapshot(&mut msg, 0, 4_000_000_000, b"").unwrap();
    assert_eq!(snapshot_made(&n.call(bad, &msg[..len], &[]).0, request), Err(Error::Refused(code::TOO_LARGE, Some(latest))));
    let (len, request) = c.create_snapshot(&mut msg, 0, latest + 1, b"").unwrap();
    assert_eq!(snapshot_made(&n.call(bad, &msg[..len], &[]).0, request), Err(Error::Refused(code::TOO_LARGE, Some(latest))));
    assert!(!snapshots(&mut n, family).iter().any(|s| s.0 == 0), "a refused snapshot is not taken");
    let (len, request) = c.create_snapshot(&mut msg, 0, latest, b"").unwrap();
    let made = snapshot_made(&n.call(bad, &msg[..len], &[]).0, request).unwrap();
    // Without a clock the node holds every lock.
    n.core.set_wall_clock(None);
    let (len, request) = c.delete_snapshot(&mut msg, good).unwrap();
    assert!(matches!(snapshot_gone(&n.call(bad, &msg[..len], &[]).0, request), Err(Error::Refused(code::NO_CLOCK, _))));
    // Nor does it take a new lock, whose length it cannot judge; the one it made is still answered, and an
    // unlocked one is taken.
    let (len, request) = c.create_snapshot(&mut msg, 1, 1, b"").unwrap();
    assert_eq!(snapshot_made(&n.call(bad, &msg[..len], &[]).0, request), Err(Error::Refused(code::NO_CLOCK, Some(1))));
    let (len, request) = c.create_snapshot(&mut msg, 0, latest, b"").unwrap();
    assert_eq!(snapshot_made(&n.call(bad, &msg[..len], &[]).0, request), Ok(made));
    let (len, request) = c.create_snapshot(&mut msg, 1, 0, b"").unwrap();
    snapshot_made(&n.call(bad, &msg[..len], &[]).0, request).unwrap();

    // Three more days pass before anybody notices: the node's later snapshots hold the ruined state, and the
    // good one is still there, the attacker still at work each day.
    for day in 12..15 {
        n.now += DAY;
        n.at(day * DAY + 100);
        for o in (1..OBJECTS).step_by(2) {
            let base = 2 + (day - 12);
            assert_eq!(put(&mut n, bad, o, base, day as u8), Ok(base + 1));
        }
    }
    assert!(snapshots(&mut n, family).iter().any(|s| s.0 == good));

    // The owner restores the snapshot from before: every object is back, byte for byte, and nothing else is.
    let (len, request) = c.restore_snapshot(&mut msg, good).unwrap();
    snapshot_restored(&n.call(owner, &msg[..len], &[]).0, request).unwrap();
    assert_eq!(listed(&mut n, family), (0..OBJECTS).collect::<Vec<_>>());
    for o in 0..OBJECTS {
        assert_eq!(get(&mut n, family, o), Ok((1, content(o, 0))), "object {o}");
    }
    // And the family goes on from there.
    assert_eq!(put(&mut n, family, 3, 1, 7), Ok(2));
    assert_eq!(get(&mut n, family, 3), Ok((2, content(3, 7))));
}

#[test]
fn changes_are_counted_per_device_once_each_and_only_what_happened() {
    let mut n = Node::new();
    let who = |d: u64| Who(d, Volume::default());
    let mut msg = vec![0u8; 1024];
    // Twenty devices: fifteen are counted apart, the rest together.
    for d in 0..20u64 {
        assert_eq!(put(&mut n, who(100 + d), d as u32, 0, 0), Ok(1));
    }
    let a: Vec<Activity> = n.core.activity(n.now).collect();
    assert_eq!(a.len(), hsp_core::WATCHED);
    assert_eq!(a[..15], (0..15).map(|d| Activity { device: 100 + d, created: 1, replaced: 0, deleted: 0, objects: 0, blocks: 3 }).collect::<Vec<_>>()[..]);
    assert_eq!(a[15], Activity { device: hsp_core::OTHERS, created: 5, replaced: 0, deleted: 0, objects: 0, blocks: 15 });
    // A device counted apart stays so.
    assert_eq!(put(&mut n, who(103), 3, 1, 1), Ok(2));
    assert_eq!(n.core.activity(n.now).nth(3), Some(Activity { device: 103, created: 1, replaced: 1, deleted: 0, objects: 1, blocks: 6 }));
    // What was refused is not counted: a stale base, an object that is not there.
    assert!(put(&mut n, who(103), 3, 1, 2).is_err());
    let (len, request) = Client::new(1).delete_object(&mut msg, 3, 1).unwrap();
    assert!(deleted(&n.call(who(103), &msg[..len], &[]).0, request).is_err());
    // A delete, and the same delete sent again: one.
    let (len, request) = Client::new(1).delete_object(&mut msg, 3, 2).unwrap();
    deleted(&n.call(who(103), &msg[..len], &[]).0, request).unwrap();
    deleted(&n.call(who(103), &msg[..len], &[]).0, request).unwrap();
    // Replaced and then deleted: two changes to one object.
    let both = Activity { device: 103, created: 1, replaced: 1, deleted: 1, objects: 1, blocks: 6 };
    assert_eq!(n.core.activity(n.now).nth(3), Some(both));
    assert_eq!((both.changed(), n.core.mass_change(n.now, 1)), (2, Some(both)));
    assert_eq!(n.core.mass_change(n.now, 2), None);
    // A new window begins empty.
    n.now += hsp_core::ACTIVITY_WINDOW;
    assert_eq!(n.core.activity(n.now).count(), 0);
    assert_eq!(put(&mut n, who(7), 50, 0, 0), Ok(1));
    assert_eq!(n.core.activity(n.now).collect::<Vec<_>>(), [Activity { device: 7, created: 1, replaced: 0, deleted: 0, objects: 0, blocks: 3 }]);
}

#[test]
fn one_object_saved_again_and_again_is_not_a_mass_change() {
    let mut n = Node::new();
    let (editor, bad) = (Who(1, Volume::default()), Who(2, Volume::default()));
    for o in 0..400 {
        assert_eq!(put(&mut n, editor, o, 0, 0), Ok(1));
    }
    // A new hour. A document saved 300 times in it: 300 changes, one object, no alarm.
    n.now += hsp_core::ACTIVITY_WINDOW;
    for v in 1..=300u64 {
        assert_eq!(put(&mut n, editor, 0, v, v as u8), Ok(v + 1));
    }
    let a = n.core.activity(n.now).next().unwrap();
    assert_eq!((a.changed(), a.objects), (300, 1));
    assert_eq!(n.core.mass_change(n.now, MASS_CHANGE), None);
    // Another device goes through different objects. The count of them is never over, and close: 99 changed
    // are not yet 100 by any count; by 125 the alarm is there, and it names that device.
    let seen_after = |n: &mut Node, from: u32, to: u32| {
        for o in from..to {
            assert_eq!(put(n, bad, o, 1, 9), Ok(2));
        }
        n.core.activity(n.now).find(|a| a.device == 2).unwrap().objects
    };
    let at_99 = seen_after(&mut n, 1, 100);
    assert!((85..=99).contains(&at_99), "{at_99} of 99");
    assert_eq!(n.core.mass_change(n.now, MASS_CHANGE), None);
    let at_125 = seen_after(&mut n, 100, 126);
    assert!((100..=125).contains(&at_125), "{at_125} of 125");
    assert_eq!(n.core.mass_change(n.now, MASS_CHANGE).map(|a| a.device), Some(2));
    let at_399 = seen_after(&mut n, 126, 400);
    assert!((250..=399).contains(&at_399), "{at_399} of 399");
    // The next hour begins empty, and the same objects are told apart afresh.
    n.now += hsp_core::ACTIVITY_WINDOW;
    assert_eq!(put(&mut n, bad, 5, 2, 1), Ok(3));
    assert_eq!(n.core.activity(n.now).collect::<Vec<_>>(), [Activity { device: 2, created: 0, replaced: 1, deleted: 0, objects: 1, blocks: 3 }]);
}

#[test]
fn a_mass_change_across_the_full_hour_is_seen() {
    // 90 objects in the last minute of an hour and 90 in the first minute of the next: no hour holds 100.
    let run = |second: u64| {
        let mut n = Node::new();
        let (family, bad) = (Who(1, Volume::default()), Who(2, Volume::default()));
        for o in 0..180 {
            assert_eq!(put(&mut n, family, o, 0, 0), Ok(1));
        }
        n.now = 5 * 3600 - 60;
        for o in 0..90 {
            assert_eq!(put(&mut n, bad, o, 1, 9), Ok(2));
        }
        assert_eq!(n.core.mass_change(n.now, MASS_CHANGE), None);
        // Before anything is counted in the new hour, the hour before still counts, less with each minute.
        let early = n.core.mass_change(5 * 3600, 70).expect("the hour before, whole");
        assert_eq!((early.device, early.changed()), (2, 0));
        assert_eq!(n.core.mass_change(5 * 3600 + 1800, 50), None);
        n.now = 5 * 3600 + second;
        for o in 90..180 {
            assert_eq!(put(&mut n, bad, o, 1, 9), Ok(2));
        }
        // What the hour shows by itself is unchanged: 90 changes, about 90 objects.
        let a = n.core.activity(n.now).find(|a| a.device == 2).unwrap();
        assert!(a.changed() == 90 && (75..=90).contains(&a.objects), "{a:?}");
        (n.core.mass_change(n.now, MASS_CHANGE), a)
    };
    // In the first minute: both halves count, and the answer names the device with this hour's changes.
    let (seen, a) = run(30);
    let seen = seen.expect("a mass change across the hour");
    assert_eq!((seen.device, seen.changed()), (2, 90));
    assert!(seen.objects > a.objects && seen.objects <= 180, "{seen:?}");
    // Fifty minutes later the first half has all but faded: two runs most of an hour apart are not one.
    assert_eq!(run(50 * 60).0, None);

    // A device that was busy two hours ago and not since counts for nothing.
    let mut n = Node::new();
    let bad = Who(2, Volume::default());
    for o in 0..150 {
        assert_eq!(put(&mut n, bad, o, 0, 0), Ok(1));
        assert_eq!(put(&mut n, bad, o, 1, 9), Ok(2));
    }
    assert!(n.core.mass_change(n.now, MASS_CHANGE).is_some());
    n.now = 2 * 3600 + 5;
    assert_eq!(put(&mut n, bad, 0, 2, 7), Ok(3));
    assert_eq!(n.core.mass_change(n.now, 2), None);
}
