// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The kernel's half of the graph of a server (ADR 0089 A8), against the real table and a server that fails.
#![cfg(feature = "graphtab")]
use neuro_core::graphsrv::{encode_access, CMD_ACCESS_EVENTS, CMD_SWEEP};
use neuro_core::outfeed::*;
use neuro_core::outtab::*;
use neuro_core::peerkey::Ip;
use neuro_core::srvgraph::{ServerGraph, CMD_OUT, CMD_OUT_EVENTS, WINDOW_S};

const ME: [u8; 4] = [192, 0, 2, 10];
const TIME: Place = Place { purpose: P_TIME, proto: UDP, ip: Ip::V4([198, 51, 100, 1]), port: 123 };
const HOOK: Place = Place { purpose: P_ALERT, proto: TCP, ip: Ip::V4([203, 0, 113, 7]), port: 443 };
const OWNER: Option<(u32, Ip)> = Some((0x1a2b3c4d, Ip::V4([192, 0, 2, 9])));

struct Kernel {
    g: ServerGraph,
    /// The next calls of this command fail, and the server is empty after each.
    fail: (u32, u32),
    events: usize,
    asked: usize,
    swept: usize,
}
impl Host for Kernel {
    fn id(&self, ip: &Ip) -> u64 {
        let b: u128 = match ip {
            Ip::V4(a) => u32::from_be_bytes(*a) as u128,
            Ip::V6(a) => u128::from_be_bytes(*a) ^ 1 << 127,
        };
        neuro_core::splitmix64(b as u64 ^ neuro_core::splitmix64((b >> 64) as u64)) | 1
    }
    fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> Option<(u32, usize)> {
        self.events += (cmd == CMD_OUT_EVENTS) as usize;
        self.asked += (cmd == CMD_OUT) as usize;
        self.swept += (cmd == CMD_SWEEP) as usize;
        if self.fail.0 == cmd && self.fail.1 > 0 {
            self.fail.1 -= 1;
            self.g = ServerGraph::zeroed();
            return None;
        }
        Some(self.g.run(cmd, input, out))
    }
}
fn kernel() -> Kernel {
    Kernel { g: ServerGraph::zeroed(), fail: (0, 0), events: 0, asked: 0, swept: 0 }
}

/// A frame to `ip`: a SYN with this sequence number, or a UDP datagram.
fn frame(proto: u8, ip: [u8; 4], port: u16, seq: u32) -> Vec<u8> {
    let mut l4 = vec![0u8; if proto == TCP { 20 } else { 8 }];
    l4[2..4].copy_from_slice(&port.to_be_bytes());
    if proto == TCP {
        l4[4..8].copy_from_slice(&seq.to_be_bytes());
        (l4[12], l4[13]) = (0x50, 2);
    }
    let mut f = vec![0u8; 12];
    f.extend([8, 0, 0x45, 0]);
    f.extend(((20 + l4.len()) as u16).to_be_bytes());
    f.extend([0, 0, 0, 0, 64, proto, 0, 0]);
    f.extend(ME);
    f.extend(ip);
    f.extend(l4);
    f
}
fn json(f: &mut OutFeed, k: &mut Kernel, now: u32, clock: Option<u64>) -> Option<String> {
    let mut s = String::new();
    f.render(k, now, clock, &mut s).unwrap().then_some(s)
}
fn machine(k: &Kernel) -> OutFeed {
    let mut f = OutFeed::new(1);
    f.declare(k, TIME, None, 1);
    f.declare(k, HOOK, OWNER, 2);
    f
}

/// The same file is read by the page's test (os/mission-control/tests/unit/outgoing.test.ts), so the two sides say the same.
#[test]
fn the_answer_is_the_one_that_the_page_reads() {
    let mut k = kernel();
    let mut f = machine(&k);
    f.took(&k, &frame(UDP, [198, 51, 100, 1], 123, 0), 3);
    // the clock is set after the first answer: what came before gets its real time
    f.took(&k, &frame(TCP, [203, 0, 113, 66], 4444, 7), 20);
    f.took(&k, &frame(TCP, [203, 0, 113, 66], 4444, 7), 21); // sent again
    f.took(&k, &frame(TCP, [203, 0, 113, 66], 4444, 8), 600);
    f.took(&k, &frame(TCP, [203, 0, 113, 7], 443, 9), 700);
    for p in 1..=5 {
        f.took(&k, &frame(TCP, [203, 0, 113, 67], p, 10), 800);
    }
    f.took(&k, &frame(47, [203, 0, 113, 68], 0, 0), 900);
    f.took(&k, &[1; 30], 901);
    println!("the feed: {} bytes", size_of::<OutFeed>());
    let got = json(&mut f, &mut k, 1000, Some(1_767_001_000)).unwrap() + "\n";
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/outgoing.json");
    if std::env::var_os("WRITE_OUTGOING").is_some() {
        std::fs::write(file, &got).unwrap();
    }
    assert_eq!(got, std::fs::read_to_string(file).unwrap());
}

#[test]
fn without_a_clock_it_says_so() {
    let mut k = kernel();
    let mut f = machine(&k);
    f.took(&k, &frame(UDP, [198, 51, 100, 1], 123, 0), 3);
    let s = json(&mut f, &mut k, 9, None).unwrap();
    assert!(s.contains("\"first\":3,\"last\":3,\"clock\":false") && s.ends_with("\"since\":1,\"clock\":false,\"complete\":true}"), "{s}");
    // six weeks later a clock that is behind makes no time before 1970
    assert!(json(&mut f, &mut k, 4_000_000, Some(5)).unwrap().contains("\"since\":0"));
}

#[test]
fn the_order_decides_and_not_the_beat() {
    let mut k = kernel();
    let mut f = OutFeed::new(1);
    // before it was allowed, while it was, and after: all in one beat
    f.took(&k, &frame(TCP, [203, 0, 113, 7], 443, 1), 2);
    f.declare(&k, HOOK, OWNER, 3);
    f.declare(&k, HOOK, OWNER, 4);
    f.took(&k, &frame(TCP, [203, 0, 113, 7], 443, 2), 5);
    f.withdraw(&k, HOOK, 6);
    f.withdraw(&k, HOOK, 7);
    f.took(&k, &frame(TCP, [203, 0, 113, 7], 443, 3), 8);
    let s = json(&mut f, &mut k, 9, None).unwrap();
    assert!(s.contains("\"expected\":false,\"count\":2,\"first\":2,\"last\":8") && s.contains("\"expected\":true,\"count\":1,\"first\":5"), "{s}");
    assert!(s.ends_with("\"complete\":true}"), "nothing was refused: {s}");
}

#[test]
fn a_server_that_fails_is_told_again_and_the_answer_says_it() {
    for cmd in [CMD_OUT_EVENTS, CMD_OUT, CMD_SWEEP] {
        let mut k = kernel();
        let mut f = machine(&k);
        f.took(&k, &frame(TCP, [203, 0, 113, 66], 4444, 1), 3);
        assert!(json(&mut f, &mut k, 4, None).unwrap().ends_with("\"complete\":true}"));
        f.took(&k, &frame(TCP, [203, 0, 113, 66], 4444, 2), 3700);
        k.fail = (cmd, 3);
        assert!((0..3).all(|_| json(&mut f, &mut k, 3700, None).is_none()) || cmd == CMD_SWEEP);
        k.fail.1 = 0;
        // allowed places are allowed again at once, and the answer is not complete for a window
        f.took(&k, &frame(TCP, [203, 0, 113, 7], 443, 3), 3800);
        let s = json(&mut f, &mut k, 3800, None).unwrap();
        assert!(s.contains("\"expected\":true") && !s.contains("\"expected\":false") && s.ends_with("\"since\":3700,\"clock\":false,\"complete\":false}"), "{cmd}: {s}");
        assert!(s.contains("\"session\":\"1a2b3c4d\",\"source\":\"192.0.2.9\""));
        assert!(json(&mut f, &mut k, 3699 + WINDOW_S, None).unwrap().ends_with("\"complete\":false}"));
        assert!(json(&mut f, &mut k, 3700 + WINDOW_S, None).unwrap().ends_with("\"complete\":true}"));
    }
    // the kernel reset it for a command of its own
    let mut k = kernel();
    let mut f = machine(&k);
    f.beat(&mut k, 2);
    k.g = ServerGraph::zeroed();
    f.was_reset(&k, 5);
    f.took(&k, &frame(TCP, [203, 0, 113, 7], 443, 3), 6);
    let s = json(&mut f, &mut k, 7, None).unwrap();
    assert!(s.contains("\"expected\":true") && s.ends_with("\"since\":5,\"clock\":false,\"complete\":false}"), "{s}");
}

#[test]
fn noise_costs_completeness_and_never_the_beginning() {
    let mut k = kernel();
    let mut f = machine(&k);
    f.took(&k, &frame(TCP, [203, 0, 113, 7], 443, 1), 3);
    f.took(&k, &frame(TCP, [203, 0, 113, 66], 4444, 1), 3);
    for i in 0..100_000u32 {
        let a = (0x0100_0000 + i).to_be_bytes();
        f.took(&k, &frame(TCP, a, 22, i), 4 + i / 1000);
        if i % 50 == 0 {
            assert!(f.beat(&mut k, 4 + i / 1000));
        }
    }
    let s = json(&mut f, &mut k, 200, None).unwrap();
    assert!(s.starts_with("{\"records\":[{\"address\":\"203.0.113.66\",\"protocol\":\"tcp\",\"port\":4444"), "{}", &s[..200]);
    assert!(s.contains("\"purpose\":\"alert\"") && s.ends_with("\"complete\":false}"));
    // every address that the server names is still known here, and the server was not asked at each beat
    assert!(!s.contains("\"address\":null") && s.contains("\"source\":\"192.0.2.9\""));
    assert!(k.asked < 30_000, "{}", k.asked);
    // a queue that overflows is said
    let (mut k, mut f) = (kernel(), OutFeed::new(1));
    (0..QUEUE as u32 + 1).for_each(|i| f.took(&k, &frame(TCP, [203, 0, 113, 1], 22, i), 2));
    assert!(json(&mut f, &mut k, 3, None).unwrap().ends_with("\"complete\":false}"));
}

#[test]
fn too_many_settings_are_said() {
    let mut k = kernel();
    let mut f = OutFeed::new(1);
    for i in 0..DECLS as u8 {
        f.declare(&k, Place { ip: Ip::V4([198, 51, 100, i]), ..HOOK }, OWNER, 2);
    }
    assert!(json(&mut f, &mut k, 3, None).unwrap().ends_with("\"complete\":true}"));
    f.declare(&k, TIME, None, 4);
    f.took(&k, &frame(UDP, [198, 51, 100, 1], 123, 0), 5);
    let s = json(&mut f, &mut k, 6, None).unwrap();
    assert!(s.contains("\"expected\":false") && s.ends_with("\"complete\":false}"));
}

#[test]
fn a_server_that_lies_is_no_answer() {
    struct Liar(Kernel, usize, u8);
    impl Host for Liar {
        fn id(&self, ip: &Ip) -> u64 {
            self.0.id(ip)
        }
        fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> Option<(u32, usize)> {
            let (st, n) = self.0.call(cmd, input, out)?;
            if cmd == CMD_OUT {
                match self.1 {
                    500 => return Some((st, n - 1)),
                    501 => return Some((st, usize::MAX)),
                    502 => return Some((3, n)),
                    i => out[i % n] ^= self.2,
                }
            }
            Some((st, n))
        }
    }
    let mut wrong = 0;
    for at in (0..32 + 48).chain([500, 501, 502]) {
        for bit in 0..8 {
            let mut k = Liar(kernel(), at, 1 << bit);
            let mut f = OutFeed::new(1);
            f.declare(&k, TIME, None, 1);
            f.took(&k, &frame(UDP, [198, 51, 100, 1], 123, 0), 3);
            let mut s = String::new();
            // whatever it says: an end, no panic, and no text but the closed lists
            wrong += !f.render(&mut k, 9, None, &mut s).unwrap() as usize;
            assert!(s.len() < 400 && s.is_ascii());
        }
    }
    assert!(wrong > 150, "{wrong}");
}

#[test]
fn ipv6_is_written_so_that_the_page_can_read_it() {
    let mut k = kernel();
    let mut f = OutFeed::new(1);
    let mut v6 = |last: [u8; 6]| {
        let mut b = vec![0u8; 12];
        b.extend([0x86, 0xDD, 0x60, 0, 0, 0, 0, 8, 17, 64]);
        b.extend([0u8; 16]);
        b.extend([0u8; 10]);
        b.extend(last);
        b.extend([0, 0, 0, 53, 0, 8, 0, 0]);
        f.took(&k, &b, 2);
    };
    v6([0xff, 0xff, 203, 0, 113, 7]);
    let s = json(&mut f, &mut k, 3, None).unwrap();
    assert!(s.contains("\"address\":\"0:0:0:0:0:ffff:cb00:7107\""), "{s}");
}

#[test]
fn a_sign_in_of_the_same_server_is_not_touched() {
    let mut k = kernel();
    let mut f = machine(&k);
    k.call(CMD_ACCESS_EVENTS, &encode_access(1, 7, 1, 0, 0, 0, 5), &mut []);
    assert!(f.beat(&mut k, 4000));
    assert_eq!(k.g.access.len(), 1);
}

#[test]
fn each_thing_is_told_once() {
    let mut k = kernel();
    let mut f = machine(&k);
    f.took(&k, &frame(TCP, [203, 0, 113, 66], 4444, 1), 3);
    for t in 4..4 + 2 * 3600 {
        // a setting that is read again each second is the same one
        f.declare(&k, TIME, None, t);
        assert!(f.beat(&mut k, t));
    }
    assert_eq!((k.events, k.swept), (1, 2));
    let s = json(&mut f, &mut k, 8000, None).unwrap();
    assert!(s.contains("\"count\":1,") && s.ends_with("\"complete\":true}"), "{s}");
}

#[test]
fn a_setting_that_was_never_used_keeps_its_story() {
    let mut k = kernel();
    let mut f = machine(&k);
    for i in 0..5000u32 {
        f.took(&k, &frame(TCP, (0x0100_0000 + i).to_be_bytes(), 22, i), 4);
        f.beat(&mut k, 4);
    }
    f.took(&k, &frame(TCP, [203, 0, 113, 7], 443, 1), 5);
    let s = json(&mut f, &mut k, 6, None).unwrap();
    assert!(s.contains("\"address\":\"203.0.113.7\"") && s.contains("\"source\":\"192.0.2.9\""));
}
