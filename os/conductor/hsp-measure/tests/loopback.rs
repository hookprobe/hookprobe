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

/// A node on a loopback port until `stop`. `lose`: one datagram in that many is dropped, in each direction
/// (0: none). How many commands it ran.
fn serve(sock: UdpSocket, enrolled: [u8; 32], lose: u32, stop: Arc<AtomicBool>) -> usize {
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

fn measure(lose: u32, plan: Plan) -> (hsp_measure::Report, usize) {
    let id = KeyPair::from_seed(Seed::new([1; 32]));
    let keys = common::node().keys.public();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (pk, s) = (*id.pk, stop.clone());
    let node = std::thread::spawn(move || serve(sock, pk, lose, s));
    let mut device = Device::new(&id, &keys);
    let mut link = Udp::open(addr).unwrap();
    let mut entropy = OsEntropy::open().unwrap();
    let report = run(&mut device, &mut link, &mut entropy, &plan);
    stop.store(true, Ordering::Relaxed);
    let commands = node.join().unwrap();
    (report.unwrap(), commands)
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
