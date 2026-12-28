// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Commands from a paired device into the HSP command core on a real volume, several in one input. The
//! device may read, write and delete in namespaces 1 to 8 and take snapshots; it is not the owner. Each input
//! starts from the same volume: another device's object in namespace 9, the sender's own object and snapshot,
//! and a transfer under way. Whatever is sent, the node answers each command with one message of the strict
//! profile; namespace 9 is as it was; an honest upload is still taken; a scrub
//! (one input in eight) finds nothing lost.
//! The command helpers are `testkit/hsp_msg.rs`, shared with the mutation test. Seeds: `48535043-seq`.
#![no_main]
#[path = "../../testkit/hsp_msg.rs"]
mod hsp_msg;

use conductor_fuzz::sequence;
use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_core::{code, msg, Core};
use hsp_msg::{chunk, parse, req, sha, Ans, Who, V};
use libfuzzer_sys::{fuzz_mutator, fuzz_target};

const DISK: usize = 1024;
const NOW: u64 = 10;

type Disk<'a> = Fs<'a, &'a mut Ram>;

fn call(core: &mut Core<'_>, fs: &mut Disk<'_>, who: &Who, m: &[u8], data: &[u8]) -> (Ans, Vec<u8>) {
    let (mut out, mut data_out) = (vec![0u8; 1400], vec![0u8; 4 * BLOCK]);
    core.set_wall_clock(Some(NOW));
    let r = core.handle(fs, who, NOW, m, data, &mut out, &mut data_out).expect("a direct engine never waits");
    assert!(r.len > 0 && r.len <= out.len() && r.data <= data_out.len(), "an answer of {} bytes with {} of data", r.len, r.data);
    (parse(&out[..r.len]), data_out[..r.data].to_vec())
}

fn upload(core: &mut Core<'_>, fs: &mut Disk<'_>, who: &Who, ns: u64, id: u64, chunks: &[Vec<u8>], manifest: &[u8]) -> Ans {
    let (a, _) = call(core, fs, who, &req(msg::BEGIN_PUT, 1, ns, &[(0, V::U(id)), (1, V::U(chunks.len() as u64)), (2, V::U(0))]), &[]);
    if a.error != 0 {
        return a;
    }
    let (t, token) = (a.u(0), a.b(1));
    for (i, c) in chunks.iter().enumerate() {
        let (p, _) = call(core, fs, who, &req(msg::PUT_CHUNK, 2, ns, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(i as u64))]), c);
        if p.error != 0 {
            let _ = call(core, fs, who, &req(msg::ABORT_TRANSFER, 3, ns, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
            return p;
        }
    }
    let hashes = chunks.iter().map(|c| sha(c)).collect();
    call(core, fs, who, &req(msg::COMMIT_OBJECT, 4, ns, &[(0, V::U(t)), (1, V::B(token)), (2, V::Hashes(hashes)), (3, V::B(manifest.to_vec())), (4, V::U(id)), (5, V::U(0))]), &[]).0
}

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| { conductor_fuzz::cbor_mutator::several(data, size, max_size, seed) });

fuzz_target!(|input: &[u8]| {
    let (owner, device) = (Who { device: 1, upto: 255 }, Who { device: 2, upto: 8 });
    let mut disk = Ram::new(DISK);
    Fs::format(&mut &mut disk).unwrap();
    let (mut bitmap, mut node, mut usage) = (vec![0u64; hpsf::Space::words(DISK as u64)], [0u8; BLOCK], hpsf::quota::Usage::new());
    let mut hashes = vec![[0u8; 32]; 1900];
    let mut fs = Fs::mount(&mut disk, &mut bitmap, &mut node).unwrap();
    fs.keep_use(&mut usage);
    fs.forget_transfers().unwrap();
    let mut core = Core::new([7; 32], &mut hashes);
    // The same beginning as the mutation test, in the same order, so the seeds' transfer number and token fit.
    let kept = [chunk(2, 90), chunk(1, 91)];
    let c = upload(&mut core, &mut fs, &owner, 9, 500, &kept, b"not yours");
    assert_eq!((c.error, c.u(1)), (0, 1), "{c:?}");
    let data = [vec![], chunk(1, 1), chunk(3, 2), vec![0x55; 100], chunk(1, 3)];
    assert_eq!(upload(&mut core, &mut fs, &device, 1, 42, &[data[1].clone(), data[2].clone()], b"mine").error, 0);
    assert_eq!(call(&mut core, &mut fs, &device, &req(msg::CREATE_SNAPSHOT, 5, 1, &[(0, V::U(3)), (1, V::U(0)), (2, V::B(b"x".to_vec()))]), &[]).0.error, 0);
    assert_eq!(call(&mut core, &mut fs, &device, &req(msg::BEGIN_PUT, 6, 1, &[(0, V::U(77)), (1, V::U(3)), (2, V::U(0))]), &[]).0.error, 0);

    for (i, m) in sequence(input, 48).into_iter().enumerate() {
        // The bulk data beside a command: one of five, by the command's place and length.
        let _ = call(&mut core, &mut fs, &device, m, &data[(i + m.len()) % data.len()]);
    }

    core.tick(&mut fs, NOW).unwrap();
    let (g, _) = call(&mut core, &mut fs, &owner, &req(msg::GET_OBJECT, 90, 9, &[(0, V::U(500))]), &[]);
    assert_eq!((g.error, g.u(0), g.u(1), g.b(2)), (0, 1, 2, b"not yours".to_vec()), "the other device's object changed: {g:?}");
    for (i, c) in kept.iter().enumerate() {
        let (a, d) = call(&mut core, &mut fs, &owner, &req(msg::GET_OBJECT, 91, 9, &[(0, V::U(500)), (1, V::U(i as u64))]), &[]);
        assert!(a.error == 0 && d == *c, "chunk {i} of the other device's object changed");
    }
    for other in [499u64, 501, 42, 77, 78] {
        let (a, _) = call(&mut core, &mut fs, &owner, &req(msg::GET_OBJECT, 92, 9, &[(0, V::U(other))]), &[]);
        assert_eq!(a.error, code::NOT_FOUND, "object {other} appeared in the namespace");
    }
    let u = upload(&mut core, &mut fs, &owner, 9, 600, &[chunk(1, 60)], b"after");
    assert!(u.error == 0 || u.error == code::FULL, "an honest upload after it all: {u:?}");
    // The scrub is half of a run's time, so one input in eight has it, chosen by the input: a finding repeats.
    if input.iter().fold(0u8, |a, b| a.wrapping_mul(31).wrapping_add(*b)) % 8 != 0 {
        return;
    }
    let mut seen = vec![0u64; hpsf::Space::words(DISK as u64)];
    let s = fs.scrub(&mut seen).unwrap();
    assert_eq!((s.lost, s.map_missing, s.map_damaged), (0, 0, 0), "{s:?}");
});
