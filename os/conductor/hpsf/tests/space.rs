// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! How much of a volume objects can have, and what is left when they are gone.
//!
//! Two faults were found here on 2026-12-22, both older than the day:
//!
//! - A key removed alone left its tree nodes behind, empty. A transfer's keys have a bottom node and the node above
//!   it to themselves, so every transfer ever made kept four blocks for good.
//! - An object's record was written where tree nodes are, at the top of the volume. Nodes die at the next change and
//!   the record does not, so after a reclaim a live pair of blocks stood every so many free ones, and no chunk
//!   larger than that distance fitted there again.
//!
//! With both, a volume of 8,192 blocks filled with objects of one 64-block chunk, reclaimed only when full, held 89
//! of them, and 69 with changes held ([`Fs::keep_changes`]); 124 is what fits if nothing else is written.
use hpsf::object::STAGE_STEP;
use hpsf::sim::Ram;
use hpsf::tree::Change;
use hpsf::{BlockDev, Fs, FsError, Space, BLOCK};

const DISK: usize = 8192;
const CHUNK: usize = 64;

/// One object of one chunk, staged as the command core stages a chunk of this size, and committed.
fn store<D: BlockDev>(fs: &mut Fs<'_, D>, id: u64, transfer: u32) -> Result<(), FsError> {
    let data = vec![id as u8; CHUNK * BLOCK];
    let mut up = fs.stage_begin(transfer, 0, CHUNK as u32)?;
    let mut h = None;
    for part in data.chunks(STAGE_STEP * BLOCK) {
        h = fs.stage_part(&mut up, part)?;
    }
    let h = h.ok_or(FsError::Missing)?;
    while fs.commit_object_step(id, transfer, &[h], b"m")?.is_none() {}
    fs.commit()
}

fn used(fs: &Fs<'_, Ram>) -> u64 {
    (0..DISK as u64).filter(|n| fs.space().used(*n)).count() as u64
}

/// Objects stored until the volume answers `Full` twice with a reclaim in between.
fn fill(hold: bool) -> u64 {
    let mut d = Ram::new(DISK);
    Fs::format(&mut d).unwrap();
    let mut bitmap = vec![0u64; Space::words(DISK as u64)];
    let mut node = [0u8; BLOCK];
    let mut changes = [Change::default(); 64];
    let mut fs = Fs::mount(d, &mut bitmap, &mut node).unwrap();
    if hold {
        fs.keep_changes(&mut changes);
    }
    let (mut stored, mut transfer) = (0u64, 0u32);
    loop {
        transfer += 1;
        match store(&mut fs, stored + 1, transfer) {
            Ok(()) => stored += 1,
            Err(FsError::Full) => {
                fs.reclaim().unwrap();
                transfer += 1;
                match store(&mut fs, stored + 1, transfer) {
                    Ok(()) => stored += 1,
                    Err(FsError::Full) => break,
                    Err(e) => panic!("{e:?}"),
                }
            }
            Err(e) => panic!("{e:?}"),
        }
        assert!(stored < 200, "the volume never fills");
    }
    // Every object reads back.
    let mut out = vec![0u8; CHUNK * BLOCK];
    for id in 1..=stored {
        assert_eq!(fs.read_chunk(id, 0, &mut out).unwrap(), CHUNK * BLOCK);
        assert_eq!(out, vec![id as u8; CHUNK * BLOCK], "object {id}");
    }
    stored
}

#[test]
fn a_small_volume_reclaimed_only_when_full_is_filled_with_objects() {
    let (plain, held) = (fill(false), fill(true));
    println!("objects of {CHUNK} blocks on {DISK} blocks: {plain}, with changes held {held}; {} fit with nothing else written", DISK / (CHUNK + 2));
    // Nine tenths of what fits (124): 89 and 69 before.
    assert!(plain >= 110, "{plain}");
    assert!(held >= 110, "{held}");
}

/// Objects stored and deleted leave nothing behind once the ring has moved past them.
#[test]
fn transfers_and_objects_that_are_gone_leave_no_block_behind() {
    for hold in [false, true] {
        let mut d = Ram::new(DISK);
        Fs::format(&mut d).unwrap();
        let mut bitmap = vec![0u64; Space::words(DISK as u64)];
        let mut node = [0u8; BLOCK];
        let mut changes = [Change::default(); 64];
        let mut fs = Fs::mount(d, &mut bitmap, &mut node).unwrap();
        if hold {
            fs.keep_changes(&mut changes);
        }
        // What the volume has in use with one raw key, after the ring has moved on.
        let settle = |fs: &mut Fs<'_, Ram>| {
            for i in 0..80u8 {
                fs.put(1, &[i; BLOCK]).unwrap();
                fs.commit().unwrap();
            }
            fs.reclaim().unwrap();
            used(fs)
        };
        let before = settle(&mut fs);
        for id in 1..=40u64 {
            store(&mut fs, id, id as u32).unwrap();
        }
        for id in 1..=40u64 {
            fs.delete_object(id).unwrap();
            fs.commit().unwrap();
        }
        let after = settle(&mut fs);
        // Before: four blocks more for each of the 40 transfers.
        assert_eq!(after, before, "changes held: {hold}");
    }
}
