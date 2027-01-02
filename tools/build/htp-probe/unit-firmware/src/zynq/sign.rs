// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BENCH ONLY: what heqk's hybrid signature check costs on the Cortex-A9 that QEMU emulates. See `signed.rs`. The build takes
//! the part to put in from the environment variable `PART` (`none`, `ed25519`, `slhdsa`; both if it is not set), so that the
//! code each part needs can be told from the sizes.
#![no_std]
#![no_main]

#[allow(dead_code)]
mod hw;
#[allow(dead_code)]
mod signed;

use core::hint::black_box;
use hw::{say, Kept};
use sensor_ingest::Reason;
use signed::{IMAGES, SIGNED};

const fn has(part: &str) -> bool {
    let Some(only) = option_env!("PART") else { return true };
    let (a, b) = (only.as_bytes(), part.as_bytes());
    let mut i = 0;
    while i < a.len() && i < b.len() && a[i] == b[i] {
        i += 1;
    }
    i == a.len() && i == b.len()
}
const ED25519: bool = has("ed25519");
const SLHDSA: bool = has("slhdsa");

/// What one call costs, and the stack it takes.
fn cost(name: &str, what: impl FnOnce() -> bool) -> bool {
    hw::repaint_stack();
    let from = hw::instructions();
    let ok = what();
    say(name, hw::instructions() - from);
    say("  stack", hw::stack_used());
    ok
}

fn main(_: Kept) -> Reason {
    hw::sizes();
    static IMAGE: [u8; 64 * 1024] = [0x5A; 64 * 1024];
    cost("hash_64_kib", || black_box(boot_abi::sha256::digest(black_box(&IMAGE)))[0] != 0x5A);
    let (mut accepted, mut refused) = (0, 0);
    for i in 0..IMAGES {
        let (good, wrong) = (signed::message(i), signed::message(i + 1));
        if ED25519 {
            accepted += cost("ed25519", || signed::ed25519(SIGNED, i, &good)) as u64;
            refused += !signed::ed25519(SIGNED, i, &wrong) as u64;
        }
        if SLHDSA {
            accepted += cost("slhdsa", || signed::slhdsa(SIGNED, i, &good)) as u64;
            refused += !cost("slhdsa_refusing", || signed::slhdsa(SIGNED, i, &wrong)) as u64;
        }
    }
    say("expected", (ED25519 as u64 + SLHDSA as u64) * IMAGES as u64);
    say("accepted", accepted);
    say("refused", refused);
    say("done", 1);
    loop {
        core::hint::spin_loop();
    }
}
