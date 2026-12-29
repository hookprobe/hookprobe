// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The measurement against a node on this machine's loopback: real UDP sockets and the host's clock under
//! the same library a simulated link carries in `hsp-link`'s tests. The node is the one those tests play,
//! from the node's own pieces, on the storage engine in memory.
use ed25519_compact::{KeyPair, Seed};
use hsp_link::device::Device;
use hsp_measure::{run, OsEntropy, Plan, Udp};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "../../hsp-link/tests/common/mod.rs"]
mod common;

/// A node that is slow to take a datagram: each one, or a stall at every fortieth.
#[derive(Clone, Copy)]
enum Slow {
    No,
    Each(Duration),
    Stall(Duration),
}

/// A node on a loopback port until `stop`. `lose`: one datagram in that many is dropped, in each direction
/// (0: none). `slow`: how it keeps the device waiting. How many commands it ran.
fn serve(sock: UdpSocket, enrolled: [u8; 32], lose: u32, slow: Slow, stop: Arc<AtomicBool>) -> usize {
    let mut node = common::node();
    node.enrolled = Some(enrolled);
    let (t0, mut buf, mut peer, mut count) = (Instant::now(), [0u8; 2048], None, 0u32);
    let lost = |count: &mut u32| {
        *count += 1;
        lose != 0 && *count % lose == 0
    };
    while !stop.load(Ordering::Relaxed) {
        let now = t0.elapsed().as_millis() as i64;
        let wait = node.deadline().map_or(20, |d| (d - now).clamp(1, 20));
        sock.set_read_timeout(Some(Duration::from_millis(wait as u64))).unwrap();
        let mut out = vec![];
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            peer = Some(from);
            match slow {
                Slow::No => {}
                Slow::Each(d) => std::thread::sleep(d),
                Slow::Stall(d) if count % 40 == 0 => std::thread::sleep(d),
                Slow::Stall(_) => {}
            }
            if n >= 8 && !lost(&mut count) {
                out = node.datagram(t0.elapsed().as_millis() as i64, &buf[..n]);
            }
        }
        out.extend(node.tick(t0.elapsed().as_millis() as i64));
        if let Some(p) = peer {
            for d in out {
                if !lost(&mut count) {
                    sock.send_to(&d, p).unwrap();
                }
            }
        }
    }
    node.sessions.iter().map(|s| s.commands).sum()
}

fn measure_slow(lose: u32, slow: Slow, plan: Plan) -> (hsp_measure::Report, usize) {
    let (mut reports, commands) = measure_runs(lose, slow, &[plan]);
    (reports.remove(0), commands)
}

/// The plans one after another on one device and one socket.
fn measure_runs(lose: u32, slow: Slow, plans: &[Plan]) -> (Vec<hsp_measure::Report>, usize) {
    let id = KeyPair::from_seed(Seed::new([1; 32]));
    let keys = common::node().keys.public();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (pk, s) = (*id.pk, stop.clone());
    let node = std::thread::spawn(move || serve(sock, pk, lose, slow, s));
    let mut device = Device::new(&id, &keys);
    let mut link = Udp::open(addr).unwrap();
    let mut entropy = OsEntropy::open().unwrap();
    let reports: Vec<_> = plans.iter().map(|plan| run(&mut device, &mut link, &mut entropy, plan)).collect();
    stop.store(true, Ordering::Relaxed);
    let commands = node.join().unwrap();
    (reports.into_iter().map(|r| r.unwrap()).collect(), commands)
}

fn measure(lose: u32, plan: Plan) -> (hsp_measure::Report, usize) {
    measure_slow(lose, Slow::No, plan)
}

fn plan(blocks: u64, chunk: u32) -> Plan {
    Plan { namespace: 1, object: 7, base: 0, blocks, chunk, window: 16, delete: true, connect_ms: 10_000, command_ms: 60_000, seed: 0x1234_5678 }
}

#[test]
fn one_mebibyte_goes_up_and_comes_back_over_real_sockets() {
    let (r, commands) = measure(0, plan(256, 16));
    assert_eq!((r.bytes, r.generation, r.deleted), (1 << 20, 1, true));
    // BEGIN_PUT, one command a chunk, the commit; the record, one command a chunk; the delete.
    assert_eq!((r.up.commands.len(), r.down.commands.len()), (18, 17));
    assert_eq!(commands, 36, "no command ran twice");
    assert_eq!((r.again, r.sessions), (0, 1));
    // More bytes crossed than the object has, each way.
    assert!(r.sent_bytes > 1 << 20 && r.received_bytes > 1 << 20);
    assert!(r.up.ms >= r.up.worst() && r.down.ms >= r.down.worst());
}

#[test]
fn a_last_chunk_shorter_than_the_others_and_a_command_smaller_than_a_chunk() {
    // 100 blocks in chunks of 48: 48, 48 and 4, each sent 16 blocks a command.
    let (r, _) = measure(0, plan(100, 48));
    assert_eq!((r.bytes, r.generation), (100 * 4096, 1));
    assert_eq!((r.up.commands.len(), r.down.commands.len()), (2 + 3 + 3 + 1, 1 + 3 + 3 + 1));
}

#[test]
fn every_byte_comes_back_when_one_datagram_in_eight_is_lost() {
    let (r, commands) = measure(8, plan(256, 16));
    assert_eq!((r.bytes, r.generation, r.deleted), (1 << 20, 1, true));
    // The link layer sends lost parts again; whatever it could not, the shell did, and nothing ran twice.
    assert_eq!(commands, 36);
}

#[test]
fn three_runs_in_one_session_each_over_the_last() {
    // What `--runs 3` does: the object is kept twice and written over, then deleted.
    let first = Plan { delete: false, ..plan(256, 16) };
    let plans = [first, Plan { base: 1, ..first }, Plan { base: 2, delete: true, ..first }];
    let (r, commands) = measure_runs(0, Slow::No, &plans);
    assert_eq!(r.iter().map(|r| (r.generation, r.deleted, r.sessions, r.again)).collect::<Vec<_>>(), [(1, false, 1, 0), (2, false, 1, 0), (3, true, 1, 0)]);
    assert_eq!(commands, 35 + 35 + 36, "no command ran twice");
    // The session was opened once, and a run's datagrams are its own: with those of the run before it would be twice as
    // many. A busy machine sends some parts again (5 % seen), so the two are not compared closer than a quarter.
    assert_eq!((r[1].connect_ms, r[2].connect_ms), (0, 0));
    assert!(r[1].sent_bytes.abs_diff(r[2].sent_bytes) < CLEAN_BYTES / 4, "{} and {}", r[1].sent_bytes, r[2].sent_bytes);
}

/// What the 1 MiB of the first test sends with nothing sent again: 1,611 datagrams, 1,123,396 bytes.
const CLEAN_BYTES: u64 = 1_123_396;

#[test]
fn a_node_that_is_slow_is_not_sent_its_parts_again() {
    // A node that needs half a millisecond a datagram (a second for the megabyte), and one that stops for
    // 100 ms at every fortieth datagram: the wait follows what the node showed, or the stall is within the
    // shortest wait. Next to nothing goes out twice. (The kernel's node on the CM5 was measured at a worst
    // turn of 10.5 ms.)
    for slow in [Slow::Each(Duration::from_micros(500)), Slow::Stall(Duration::from_millis(100))] {
        let (r, commands) = measure_slow(0, slow, plan(256, 16));
        assert_eq!((r.generation, r.again, commands), (1, 0, 36));
        assert!(r.sent_bytes < CLEAN_BYTES + CLEAN_BYTES / 50, "{} bytes went out", r.sent_bytes);
    }
}

/// The limit, measured and not asserted on a clock: a node that stops for a whole second at a time is sent
/// its window again while it sleeps (the wait starts at 100 ms on a fast path and doubles), and takes each
/// repeat as one more datagram to be slow on. 1 MiB then sends about three times its bytes. Seen first by
/// HomePods under QEMU with a debug kernel (3,097,140 bytes, 2026-12-22). `cargo test -- --ignored --nocapture`.
#[test]
#[ignore = "takes more than a minute; prints figures"]
fn a_node_that_stalls_for_a_second_is_sent_about_three_times_the_bytes() {
    let (r, commands) = measure_slow(0, Slow::Stall(Duration::from_secs(1)), plan(256, 16));
    println!("stalls of 1 s: up {} ms, down {} ms, {} datagrams and {} bytes out ({} with nothing sent again), {} commands sent again", r.up.ms, r.down.ms, r.sent, r.sent_bytes, CLEAN_BYTES, r.again);
    assert_eq!((r.generation, commands), (1, 36), "every byte came back and no command ran twice");
}
