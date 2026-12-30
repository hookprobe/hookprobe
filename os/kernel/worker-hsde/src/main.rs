// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One row of `hsde_store::probe` for each job, on a worker core with vector instructions. The job's `a` is the width. The
//! working memory and the numbers lie in the worker's arena, never on its 16 KiB stack; the row goes to the result region.
#![no_std]
#![no_main]

use heqk_worker::job::{op, status, EngineEntry, EngineEnv};
use hsde_store::probe::{row, Work};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: a breakpoint: the worker's vectors record it and park the core.
    unsafe { core::arch::asm!("brk #0x7e", options(nomem, nostack)) };
    loop {}
}

const _: EngineEntry = engine_entry;

fn ticks() -> u64 {
    let t: u64;
    // SAFETY: the generic timer's counter, read after everything before it.
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) t, options(nomem, nostack)) };
    t
}

/// # Safety
/// Called by the worker executive only, with regions that core 0 mapped for this worker.
#[no_mangle]
#[link_section = ".text.engine_entry"]
pub unsafe extern "C" fn engine_entry(opc: u32, a: u64, _: u64, env: *const EngineEnv, value: *mut u64) -> u32 {
    let env = unsafe { &*env };
    let own = core::mem::size_of::<Work>();
    if opc != op::ENGINE_INFER || (env.arena_len as usize) <= own || env.arena % 8 != 0 || env.result_len < 64 {
        return status::BAD_PARAMS;
    }
    // SAFETY: the arena is this worker's alone; the first part is `Work` (plain numbers, any bytes are valid), the rest the memory.
    let (work, memory) = unsafe {
        (
            &mut *(env.arena as *mut Work),
            core::slice::from_raw_parts_mut((env.arena as usize + own) as *mut u8, env.arena_len as usize - own),
        )
    };
    let Some(r) = row(a as u32, memory, work, &mut ticks) else { return status::BAD_PARAMS };
    let all = [u64::from(r.width), r.numbers, r.pack, r.interleaved, r.plain, r.filter, r.group, u64::from(r.wrong)];
    // SAFETY: 64 bytes of the result region (checked above) and the caller's value.
    unsafe {
        core::ptr::copy_nonoverlapping(all.as_ptr(), env.result as *mut u64, all.len());
        *value = r.numbers;
    }
    status::OK
}
