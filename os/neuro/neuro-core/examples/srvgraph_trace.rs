// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Commands to the graph of a server and the answers of the library, for `os/neuro/el0-graph/run_server.py`, which gives the same commands
//! to the built program. Written to standard output as `[cmd u32][in_len u32][status u32][out_len u32]`, IN, OUT.
//! Made-up traffic: a week with noise, a full table, sign-ins, sweeps, and commands that make no sense.
use neuro_core::accesstab as at;
use neuro_core::graphsrv::{encode_access, CMD_ACCESS, CMD_ACCESS_EVENTS, CMD_RESET, CMD_SWEEP, OUT_MAX};
use neuro_core::outtab::*;
use neuro_core::srvgraph::*;
use std::io::Write;

fn main() {
    let (mut g, mut out, mut w) = (ServerGraph::zeroed(), vec![0u8; OUT_MAX], std::io::stdout().lock());
    let mut s = 9u64;
    let mut rnd = |n: u64| {
        s += 1;
        neuro_core::splitmix64(s) % n
    };
    let mut run = |cmd: u32, inb: &[u8]| {
        let (st, n) = g.run(cmd, inb, &mut out);
        for v in [cmd, inb.len() as u32, st, n as u32] {
            w.write_all(&v.to_le_bytes()).unwrap();
        }
        w.write_all(inb).unwrap();
        w.write_all(&out[..n]).unwrap();
    };
    let ask = |which: u8, skip: u32| [&[which, 0, 0, 0][..], &skip.to_le_bytes()].concat();
    let access = |q: u8, kind: u8, id: u64| [&[q, kind, 0, 0, 0, 0, 0, 0][..], &id.to_le_bytes()].concat();
    for round in 0..40u32 {
        let t = 1000 + round * 20_000;
        for p in 0..DECLS as u64 / 4 {
            let what = if rnd(4) == 0 { W_WITHDRAW } else { W_DECLARE };
            let who = if what == W_DECLARE && p % 2 == 0 { (round as u64 + 1, 50 + p) } else { (0, 0) };
            run(CMD_OUT_EVENTS, &encode_out_event(what, P_ALERT, TCP, 1 + p, 443, t, who));
        }
        let evs: Vec<u8> = (0..300).flat_map(|i| {
            let (addr, port) = if i % 3 == 0 { (1 + rnd(8), 443) } else { (1 + rnd(if round % 5 == 0 { u64::MAX - 1 } else { 90 }), rnd(9) as u16) };
            encode_out_event(W_STARTED, 0, if i % 7 == 0 { UDP } else { TCP }, addr, port, t + i, (0, 0))
        }).collect();
        run(CMD_OUT_EVENTS, &evs);
        let evs: Vec<u8> = (0..400u32).flat_map(|i| {
            let ses = 1 + rnd(60);
            match i % 4 {
                0 => encode_access(at::K_SIGNED_IN, ses, at::O_USER, 0, 0, 0, t + i),
                1 => encode_access(at::K_USED_FROM, ses, at::O_OUTSIDE, 1 + rnd(20), 0, 0, t + i),
                2 => encode_access(at::K_REFUSED_AT, 0, at::O_OUTSIDE, 1 + rnd(1000), 0, 0, t + i),
                _ => encode_access(at::K_DID, ses, at::O_NONE, 0, 1 + rnd(15) as u8, at::R_DONE, t + i),
            }
        }).collect();
        run(CMD_ACCESS_EVENTS, &evs);
        for a in [ask(0, 0), ask(1, 0), ask(0, 20), ask(0, 1000), ask(2, 0), vec![0; 7]] {
            run(CMD_OUT, &a);
        }
        for a in [access(at::Q_ALL, 0, 0), access(at::Q_SOURCE, at::O_OUTSIDE, 5), access(at::Q_SESSION, 0, 7), access(9, 0, 0)] {
            run(CMD_ACCESS, &a);
        }
        run(CMD_SWEEP, &(t + 400).to_le_bytes());
        // bytes without a meaning
        let junk: Vec<u8> = (0..rnd(900)).map(|_| rnd(if round % 2 == 0 { 4 } else { 256 }) as u8).collect();
        run([CMD_OUT_EVENTS, CMD_ACCESS_EVENTS, CMD_OUT, CMD_SWEEP, 1, 77][round as usize % 6], &junk);
    }
    run(CMD_RESET, &[]);
    run(CMD_OUT, &ask(0, 0));
}
