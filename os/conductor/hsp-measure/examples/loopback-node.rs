// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A node on this machine's loopback to try `hsp-measure` against, with no device: the node `hsp-link`'s
//! tests play (fixed test keys, a 32 MiB volume in memory), on a UDP port. It writes the key file of the one
//! device it knows and serves until it is stopped.
//!
//! ```text
//! cargo run --release -p hsp-measure --example loopback-node -- 127.0.0.1:7654 /tmp/key
//! cargo run --release -p hsp-measure -- --node 127.0.0.1:7654 --key-file /tmp/key --mib 16
//! ```
//!
//! Test keys, known to everyone: never a node for anything real.
use std::net::UdpSocket;
use std::time::{Duration, Instant};

#[path = "../../hsp-link/tests/common/mod.rs"]
mod common;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let (Some(addr), Some(file)) = (argv.get(1), argv.get(2)) else {
        eprintln!("usage: loopback-node 127.0.0.1:PORT KEY-FILE");
        std::process::exit(2);
    };
    let seed = [1u8; 32];
    let id = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed));
    let mut node = common::node();
    node.enrolled = Some(*id.pk);
    let keys = node.keys.public();
    std::fs::write(file, format!("seed={}\nnode_x25519={}\nnode_mlkem768={}\n", hex(&seed), hex(&keys.x_pk()), hex(keys.k_ek_bytes()))).expect("the key file");
    let sock = UdpSocket::bind(addr).expect("the port");
    assert!(sock.local_addr().expect("an address").ip().is_loopback(), "test keys: loopback only");
    println!("NODE on {addr}, key file {file}");
    let (t0, mut buf, mut peer) = (Instant::now(), [0u8; 2048], None);
    loop {
        let now = t0.elapsed().as_millis() as i64;
        let wait = node.deadline().map_or(50, |d| (d - now).clamp(1, 50));
        sock.set_read_timeout(Some(Duration::from_millis(wait as u64))).expect("a timeout");
        let mut out = vec![];
        if let Ok((n, from)) = sock.recv_from(&mut buf) {
            peer = Some(from);
            if n >= 8 {
                out = node.datagram(t0.elapsed().as_millis() as i64, &buf[..n]);
            }
        }
        out.extend(node.tick(t0.elapsed().as_millis() as i64));
        if let Some(p) = peer {
            for d in out {
                let _ = sock.send_to(&d, p);
            }
        }
    }
}
