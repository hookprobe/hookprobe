// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Start-up, two serial lines, the timer and the stack's high-water mark. All the `unsafe` of the program is here.
//!
//! Register addresses and bits are those of QEMU 11.1.0's own models (`hw/char/cadence_uart.c`, `hw/arm/xilinx_zynq.c`,
//! `hw/timer/a9gtimer.c`, `hw/cpu/a9mpcore.c`). They have not been checked against the maker's manual.
use core::arch::global_asm;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use sensor_ingest::Reason;

const PAINT: u32 = 0x5AC3_965A;

// Interrupts stay off. The stack is painted from its bottom up, then .bss is zeroed; `KEPT` is in neither.
global_asm!(
    ".section .text.start, \"ax\"",
    ".global _start",
    "_start:",
    "  cpsid if",
    "  ldr sp, =__stack_top",
    "  ldr r0, =__stack_bottom",
    "  ldr r1, =__stack_top",
    "  ldr r2, ={paint}",
    "1: cmp r0, r1",
    "  strlo r2, [r0], #4",
    "  blo 1b",
    "  ldr r0, =__bss_start",
    "  ldr r1, =__bss_end",
    "  mov r2, #0",
    "2: cmp r0, r1",
    "  strlo r2, [r0], #4",
    "  blo 2b",
    "  bl {begin}",
    paint = const PAINT,
    begin = sym begin,
);

extern "C" {
    fn _start() -> !;
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_end: u8;
    static __data_end: u8;
    static __bss_end: u8;
    static mut __stack_bottom: u32;
    static __stack_top: u32;
}

/// What outlasts a restart of this program. A unit keeps its boot counter in storage that only counts up.
#[derive(Clone, Copy)]
pub struct Kept {
    pub boot: u32,
    pub reason: Reason,
}

const KEPT_MAGIC: u32 = 0x4B45_5054;
/// Magic, boot, reason.
#[link_section = ".noinit"]
static mut KEPT: [u32; 3] = [0; 3];

/// Memory that outlasts a restart as [`KEPT`] does, in place of a unit's flash.
#[cfg(feature = "zynq-update")]
#[link_section = ".noinit"]
static mut LASTING: [u8; super::slots::SIZE] = [0; super::slots::SIZE];

/// [`LASTING`], once in each life. Before the first start it holds anything.
#[cfg(feature = "zynq-update")]
pub fn lasting() -> Option<&'static mut [u8; super::slots::SIZE]> {
    static mut TAKEN: bool = false;
    // SAFETY: one core and no interrupts, so nothing runs beside this. TAKEN, which a restart zeroes, lets one call in each
    // life through, so this is the only reference; any bytes are a value of the type.
    unsafe {
        if read_volatile(addr_of!(TAKEN)) {
            return None;
        }
        write_volatile(addr_of_mut!(TAKEN), true);
        Some(&mut *addr_of_mut!(LASTING))
    }
}

const REASONS: [Reason; 5] = [Reason::PowerOn, Reason::Watchdog, Reason::Commanded, Reason::Update, Reason::Fault];

/// Room for the firmware's state outside the stack, which would otherwise hold a copy or two of it for good.
#[repr(align(8))]
struct Room(#[allow(dead_code)] [u8; 32 * 1024]);
static mut ROOM: Room = Room([0; 32 * 1024]);
static mut SETTLED: bool = false;

/// Puts what `make` makes in its lasting place. `None` if it makes nothing, or on a second call in one life.
#[inline(never)]
pub fn settle<T>(make: impl FnOnce() -> Option<T>) -> Option<&'static mut T> {
    const { assert!(size_of::<T>() <= size_of::<Room>() && align_of::<T>() <= align_of::<Room>()) };
    // SAFETY: one core and no interrupts, so nothing runs beside this. SETTLED lets one call in each life through, so the
    // reference handed out is the only one to ROOM, which is large and aligned enough for a T and is written before it is
    // read. A restart leaves every reference behind and zeroes both.
    unsafe {
        if read_volatile(addr_of!(SETTLED)) {
            return None;
        }
        write_volatile(addr_of_mut!(SETTLED), true);
        let at = addr_of_mut!(ROOM).cast::<T>();
        at.write(make()?);
        Some(&mut *at)
    }
}

extern "C" fn begin() -> ! {
    // SAFETY: one core, interrupts off, and no reference to KEPT is ever made: nothing else reads or writes it meanwhile.
    let [magic, boot, reason] = unsafe { read_volatile(addr_of!(KEPT)) };
    let kept = match REASONS.get(reason as usize) {
        Some(r) if magic == KEPT_MAGIC => Kept { boot, reason: *r },
        _ => Kept { boot: 1, reason: Reason::PowerOn },
    };
    Uart::Node.enable();
    Uart::Console.enable();
    reg(TIMER + 0x08, Some(1)); // control: run, no prescaler
    again(kept.boot, super::main(kept))
}

fn again(boot: u32, reason: Reason) -> ! {
    let at = REASONS.iter().position(|r| *r == reason).unwrap_or(0) as u32;
    say("starting_again", at.into());
    // SAFETY: as in `begin`. `_start` sets the stack up anew and never returns here, so nothing on this one is used again.
    unsafe {
        write_volatile(addr_of_mut!(KEPT), [KEPT_MAGIC, boot.wrapping_add(1), at]);
        _start()
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    say("PANIC_line", info.location().map_or(0, |l| l.line().into()));
    // SAFETY: as in `begin`.
    let boot = unsafe { read_volatile(addr_of!(KEPT[1])) };
    again(boot, Reason::Fault)
}

/// Reads the register at `at`, or writes it.
fn reg(at: usize, value: Option<u32>) -> u32 {
    // SAFETY: private to this module, and every caller passes the address of a 32-bit register of a device named above. The
    // memory management unit is off, so the address is the device's.
    unsafe {
        match value {
            Some(v) => {
                write_volatile(at as *mut u32, v);
                v
            }
            None => read_volatile(at as *const u32),
        }
    }
}

const TIMER: usize = 0xF8F0_0200;

/// Ticks of the global timer. In QEMU one is 10 ns.
fn ticks() -> u64 {
    loop {
        let high = reg(TIMER + 0x04, None);
        let low = reg(TIMER, None);
        if reg(TIMER + 0x04, None) == high {
            return (high as u64) << 32 | low as u64;
        }
    }
}
pub fn now_us() -> u64 {
    ticks() / 100
}
/// With `-icount shift=0` an instruction takes 1 ns of QEMU's time, so a tick is ten of them.
pub fn instructions() -> u64 {
    ticks() * 10
}

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Uart {
    Node = 0xE000_0000,
    Console = 0xE000_1000,
}

impl Uart {
    fn enable(self) {
        reg(self as usize, Some(0x14)); // control: receive and transmit enabled
    }
    pub fn put(self, b: u8) {
        while reg(self as usize + 0x2C, None) & 0x10 != 0 {} // status: transmit queue full
        reg(self as usize + 0x30, Some(b.into()));
    }
    pub fn get(self) -> Option<u8> {
        // status: receive queue empty
        (reg(self as usize + 0x2C, None) & 0x02 == 0).then(|| reg(self as usize + 0x30, None) as u8)
    }
}

/// One line on the console: a name and a number.
pub fn say(name: &str, mut n: u64) {
    name.bytes().for_each(|b| Uart::Console.put(b));
    Uart::Console.put(b' ');
    let (mut digits, mut i) = ([0u8; 20], 20);
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    digits[i..].iter().for_each(|b| Uart::Console.put(*b));
    Uart::Console.put(b'\n');
}

pub fn sizes() {
    // only the addresses of the linker's symbols are used
    let at = |s: *const u8| s as usize as u64;
    say("text", at(addr_of!(__text_end)) - at(addr_of!(__text_start)));
    say("rodata", at(addr_of!(__rodata_end)) - at(addr_of!(__text_end)));
    say("data_and_bss", at(addr_of!(__bss_end)) - at(addr_of!(__rodata_end)));
}

/// Paints the stack below this function's frame again, so that `stack_used` starts over.
#[inline(never)]
pub fn repaint_stack() {
    let here = 0u32;
    // nothing is called from here on, and this leaves room for what the frame may hold below `here`
    let end = addr_of!(here) as usize - 512;
    let mut at = addr_of_mut!(__stack_bottom);
    while (at as usize) < end {
        // SAFETY: from the stack's lowest word up to 512 bytes below this frame: no live frame is there, and interrupts are off.
        unsafe {
            write_volatile(at, PAINT);
            at = at.add(1);
        }
    }
}

/// The most stack used since it was last painted: everything above the lowest word that is no longer painted.
pub fn stack_used() -> u64 {
    let (mut at, top) = (addr_of!(__stack_bottom), addr_of!(__stack_top));
    // SAFETY: `at` stays between the two symbols, which bound memory that is only the stack's, and is aligned.
    unsafe {
        while at < top && read_volatile(at) == PAINT {
            at = at.add(1);
        }
    }
    top as usize as u64 - at as usize as u64
}
