#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// ADR 0071 P0 on the device (P5 step 2, kernel/src/p0node.rs): the bytes a device's P0 node receives are untrusted
// (the harness runs in EL0; on a LAN node they come off the wire). The node is the Conductor's unchanged
// `conductor_worker::Worker`; the kernel only supplies its executor (a worker core), its record device and its key.
// The condition the kernel session set before p0node leaves `smpboot`: the untrusted path never panics and refuses
// without running anything.
//   mode 0 — arbitrary bytes as `signed capability ‖ request` (and as a quote request): no panic, the executor never
//            runs (nothing here can carry a valid device signature).
//   mode 1 — a GENUINE call (built once through the Conductor's own harness + signer, as the build tool records it)
//            with fuzzer-chosen byte edits: any edit that changes the bytes must be refused before the executor
//            runs (the device signature covers the capability, the capability binds the request hash). The unedited
//            call runs exactly once, and a second delivery of it is refused (replay).
use conductor_core::class::{DataClass, Tier};
use conductor_core::crypto::{public_key, sign};
use conductor_core::durable::{BlockDev, IoError};
use conductor_core::harness::Harness;
use conductor_core::job::Verdict;
use conductor_mock::*;
use conductor_worker::{Executor, Layout, ResultKey, Run, Worker};
use libfuzzer_sys::fuzz_target;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::OnceLock;

const LAYOUT: Layout = Layout { high_water_lo: 64, epoch_lo: 66 };

struct Ram(Vec<[u8; 512]>);
impl BlockDev for Ram {
    fn read_block(&self, lba: u64, out: &mut [u8; 512]) -> Result<(), IoError> {
        *out = *self.0.get(lba as usize).ok_or(IoError)?;
        Ok(())
    }
    fn write_block(&mut self, lba: u64, data: &[u8; 512]) -> Result<(), IoError> {
        *self.0.get_mut(lba as usize).ok_or(IoError)? = *data;
        Ok(())
    }
}

struct Key([u8; 32]);
impl ResultKey for Key {
    fn public_key(&self) -> [u8; 32] {
        public_key(&self.0)
    }
    fn sign(&self, tag: &[u8], msg: &[u8]) -> Option<[u8; 64]> {
        sign(&self.0, tag, msg)
    }
}

/// Counts the calls that reached the compute. Mirrors the kernel RingExecutor's own checks (model, op, prompt size).
struct Probe(Rc<Cell<u32>>, [u8; 32]);
impl Executor for Probe {
    fn run(&mut self, op: u8, model: &[u8; 32], prompt: &[u8], out: &mut [u8]) -> Result<Run, u16> {
        self.0.set(self.0.get() + 1);
        if *model != self.1 {
            return Err(0x0201);
        }
        if op != conductor_core::cap::op::INFER && op != conductor_core::cap::op::INVESTIGATE {
            return Err(0x0202);
        }
        if prompt.is_empty() || prompt.len() > 24 * 1024 {
            return Err(0x0203);
        }
        let n = 4.min(out.len());
        out[..n].copy_from_slice(&b"okay"[..n]);
        Ok(Run { len: n, compute_ms: 1, ttft_ms: 1 })
    }
    fn quote(&self, _q: &conductor_core::frame::QuoteRequest) -> (bool, u32, u32, u8) {
        (true, 1, 1, 0)
    }
}

fn node(model: [u8; 32]) -> (Worker<Ram, Key, Probe>, Rc<Cell<u32>>) {
    let runs = Rc::new(Cell::new(0));
    let w = Worker::boot(Ram(vec![[0; 512]; 128]), LAYOUT, Key(WORKER_SEED), Probe(runs.clone(), model), public_key(&DEVICE_SEED), Tier::P1).expect("record device");
    (w, runs)
}

/// One genuine call: (tx, session, now_ms, model).
struct Genuine {
    tx: Vec<u8>,
    session: [u8; 32],
    now: u64,
    model: [u8; 32],
}

fn genuine() -> &'static Genuine {
    static G: OnceLock<Genuine> = OnceLock::new();
    G.get_or_init(|| {
        struct Rec {
            w: Worker<Ram, Key, Probe>,
            first: Option<(Vec<u8>, [u8; 32], u64)>,
        }
        impl Remote for Rec {
            fn tier(&self) -> Tier {
                Tier::P1
            }
            fn receive(&mut self, tx: &[u8], session: &[u8; 32], now_ms: u64) -> Vec<Vec<u8>> {
                if !tx.starts_with(&conductor_core::frame::QREQ_MAGIC) && self.first.is_none() {
                    self.first = Some((tx.to_vec(), *session, now_ms));
                }
                let mut v = vec![];
                self.w.handle(tx, session, now_ms, &mut |f| v.push(f.to_vec()));
                v
            }
        }
        let (w, _) = node(MODEL);
        let mut rec = Rec { w, first: None };
        let mut k = Kernel::new(policy_p1(), Tier::P1);
        let mut h = Box::new(Harness::new());
        let evidence = vec![Ev { id: 1, class: DataClass::Public, required: false, text: "42 connections to 203.0.113.9:443 in 10 min".into() }];
        let job = JobBuilder { tools: 0, l0: Verdict::Benign as u8, out_total: 4096, compute_total: 600_000, per_call: 120_000, evidence, ..Default::default() };
        let _ = k.run(&mut h, &job.encode(), env_with(policy_p1(), public_key(&WORKER_SEED), Tier::P1), &mut rec);
        let (tx, session, now) = rec.first.expect("the harness sent no capability");
        // Control: the genuine call runs once on a fresh node, and is refused the second time.
        let (mut w, runs) = node(MODEL);
        w.handle(&tx, &session, now, &mut |_| {});
        assert_eq!(runs.get(), 1, "the genuine call must run");
        w.handle(&tx, &session, now, &mut |_| {});
        assert_eq!(runs.get(), 1, "a replay must not run");
        Genuine { tx, session, now, model: MODEL }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let g = genuine();
    let (mut w, runs) = node(g.model);
    match mode % 2 {
        0 => {
            // Arbitrary bytes: first 32 the session, next 8 the clock, the rest the message.
            if rest.len() < 40 {
                return;
            }
            let session: [u8; 32] = rest[..32].try_into().unwrap();
            let now = u64::from_le_bytes(rest[32..40].try_into().unwrap());
            let mut frames = 0usize;
            w.handle(&rest[40..], &session, now, &mut |_| frames += 1);
            assert_eq!(runs.get(), 0, "arbitrary bytes reached the compute");
        }
        _ => {
            // Edits to a genuine call: (u16 position, u8 xor) triples.
            let mut tx = g.tx.clone();
            for e in rest.chunks_exact(3) {
                let pos = u16::from_le_bytes([e[0], e[1]]) as usize % tx.len();
                tx[pos] ^= e[2];
            }
            w.handle(&tx, &g.session, g.now, &mut |_| {});
            if tx != g.tx {
                assert_eq!(runs.get(), 0, "an edited call reached the compute");
            } else {
                assert_eq!(runs.get(), 1, "the genuine call must run");
                w.handle(&tx, &g.session, g.now, &mut |_| {});
                assert_eq!(runs.get(), 1, "a replay reached the compute");
            }
        }
    }
});
