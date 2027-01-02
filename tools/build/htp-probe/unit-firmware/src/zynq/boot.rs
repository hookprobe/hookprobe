// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BENCH ONLY: the scenes of `scenes.rs` on the Cortex-A9 that QEMU emulates. TEST keys; no image is run.
#![no_std]
#![no_main]

#[allow(dead_code)]
mod hw;
mod scenes;
#[allow(dead_code)]
mod signed;

use hw::{say, Kept};
use sensor_ingest::Reason;

fn main(_: Kept) -> Reason {
    hw::sizes();
    let Some(memory) = hw::settle(|| Some(scenes::Memory::factory())) else { return Reason::Fault };
    hw::repaint_stack();
    let (mut ok, mut all, mut from) = (0, 0, hw::instructions());
    scenes::play(memory, |name, good| {
        all += 1;
        ok += good as u64;
        say(if good { "ok" } else { "WRONG" }, all);
        say(name, hw::instructions() - from);
        from = hw::instructions();
    });
    say("stack", hw::stack_used());
    say("expected", scenes::SCENES);
    say("accepted", ok);
    say("refused", all);
    say("done", 1);
    loop {
        core::hint::spin_loop();
    }
}
