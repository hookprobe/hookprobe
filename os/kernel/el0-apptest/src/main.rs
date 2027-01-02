// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The test program of the host for installed programs (ADR 0095). The first byte of a request says what to do; most of it
//! is what a broken or hostile program would do. The answers show the kernel's side of `hal::appabi` at work.
#![no_std]
#![no_main]

use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use hal::appabi::*;

#[cfg(feature = "cm5")]
const BASE: usize = BASE_CM5;
#[cfg(not(feature = "cm5"))]
const BASE: usize = BASE_QEMU;
const IO: usize = BASE + IO_AT;

/// In .bss: a restart must forget them.
static mut COUNT: u32 = 0;
static mut KEPT: [u8; 8] = [0; 8];
/// In .data: a restart must bring back this value.
static mut FIRST: u32 = 0x5157_0001;
/// The answer in pieces that is under way: how many are left, and which one comes next.
static mut LEFT: u32 = 0;
static mut NEXT: u32 = 0;

/// The body of a web answer that is under way: how many bytes are still to come, of `WHOLE`.
static mut WEB_LEFT: usize = 0;

/// What to do with the block that was asked for, and the clock's last word.
static mut TASK: u8 = 0;
static mut TIME: u64 = 0;
/// The block the clock counts in.
const CLOCK: u32 = 15;

/// Ask for a block, or have it written: the exchange memory holds its bytes already.
fn block(io: Io, task: u8, write: bool, n: u32) -> ! {
    unsafe { TASK = task };
    w32(io.out_at(), n);
    end(if write { ST_WRITE } else { ST_READ }, if write { BLOCK_MAX as u32 } else { 4 })
}

/// The kernel's word about it, and the request goes on.
fn goes_on(io: Io, input: &[u8]) -> ! {
    use hal::appweb::HEAD;
    let word = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
    let o = unsafe { core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, io.out_max()) };
    match unsafe { TASK } {
        // a page of three bytes: the word, and how the block begins and ends
        b'w' => {
            let d = &input[4..];
            o[..HEAD].copy_from_slice(&[0, 4, 0, 0, 3, 0, 0, 0]);
            o[HEAD..HEAD + 3].copy_from_slice(&[b'0' + word as u8, d.first().copied().unwrap_or(b'-'), d.last().copied().unwrap_or(b'-')]);
            end(ST_OK, HEAD as u32 + 3)
        }
        b'f' => block(io, b'f', false, 0),
        b't' => {
            let d = &mut o[4..BLOCK_MAX];
            if word == BLOCK_DATA { d.copy_from_slice(&input[4..]) } else { d.fill(0) }
            d[0] += 1;
            d[d.len() - 1] = (unsafe { TIME } != 0) as u8;
            block(io, b'e', true, CLOCK)
        }
        _ => end(ST_OK, 0),
    }
}

fn r32(at: usize) -> u32 {
    unsafe { read_volatile((IO + at) as *const u32) }
}
fn w32(at: usize, v: u32) {
    unsafe { write_volatile((IO + at) as *mut u32, v) }
}
fn call(n: u64) {
    unsafe { core::arch::asm!("svc #0", in("x8") n, inout("x0") 1u64 => _, in("x1") 1u64) }
}
fn leave() -> ! {
    unsafe { core::arch::asm!("svc #0", in("x8") 6u64, options(noreturn)) }
}
fn end(status: u32, out: u32) -> ! {
    w32(H_STATUS, status);
    w32(H_OUT, out);
    leave()
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // no word about it: the kernel sees ST_NONE
    leave()
}

/// One piece of an answer: a whole second half, filled with the number of the piece.
fn piece(io: Io) -> ! {
    unsafe {
        let n = NEXT;
        NEXT = n.wrapping_add(1);
        core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, io.out_max()).fill(n as u8);
        if LEFT != u32::MAX {
            LEFT -= 1;
        }
        end(if LEFT == 0 { ST_OK } else { ST_MORE }, io.out_max() as u32)
    }
}

/// A web page (`hal::appweb`): the honest ones, and what a broken program would say.
fn web(io: Io, input: &[u8]) -> ! {
    use hal::appweb::{asked, GET, HEAD};
    let Some((method, path, body)) = asked(input) else { end(ST_BAD_INPUT, 0) };
    let o = unsafe { core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, io.out_max()) };
    // status, type, the length it says; the body goes from HEAD on
    let mut say = |status: u8, kind: u8, len: usize| {
        o[..HEAD].copy_from_slice(&[status, kind, 0, 0, len as u8, (len >> 8) as u8, (len >> 16) as u8, 0]);
    };
    match path {
        "/" => {
            say(0, 0, 14);
            o[HEAD..HEAD + 14].copy_from_slice(b"<h1>Hello</h1>");
            end(ST_OK, HEAD as u32 + 14)
        }
        // a page with a script, for a real browser
        "/page" => {
            const PAGE: &[u8] = b"<!doctype html><title>Test</title><h1>Hello</h1><p id=a></p><script>fetch('echo/from-its-script').then(r=>r.text()).then(t=>{document.querySelector('#a').textContent=t})</script>";
            say(0, 0, PAGE.len());
            o[HEAD..HEAD + PAGE.len()].copy_from_slice(PAGE);
            end(ST_OK, (HEAD + PAGE.len()) as u32)
        }
        // what came over, sent back
        p if p.starts_with("/echo") => {
            let n = 1 + p.len() + body.len();
            say(0, 4, n);
            o[HEAD] = if method == GET { b'G' } else { b'P' };
            o[HEAD + 1..][..p.len()].copy_from_slice(p.as_bytes());
            o[HEAD + 1 + p.len()..][..body.len()].copy_from_slice(body);
            end(ST_OK, (HEAD + n) as u32)
        }
        "/big" | "/over" => {
            let len = if path == "/big" { 8192 } else { 8193 };
            say(0, 11, len);
            o[HEAD..].fill(b'x');
            unsafe { WEB_LEFT = len - (io.out_max() - HEAD) };
            end(ST_MORE, io.out_max() as u32)
        }
        "/status" => {
            say(99, 0, 0);
            end(ST_OK, HEAD as u32)
        }
        // says ten and gives five, and the other way round
        "/short" | "/long" => {
            let (says, gives) = if path == "/short" { (10, 5) } else { (5, 10) };
            say(0, 4, says);
            end(ST_OK, HEAD as u32 + gives)
        }
        "/panic" => panic!(),
        "/forever" => block(io, b'f', false, 0),
        "/beyond" => block(io, b'w', true, 16),
        // /get/<block> and /put/<block>/<byte>, both one letter from 'a' on
        p if p.len() >= 6 && (p.starts_with("/get/") || p.starts_with("/put/")) => {
            let p = p.as_bytes();
            let n = (p[5] - b'a') as u32;
            if p[1] == b'p' {
                o[4..BLOCK_MAX].fill(p[7]);
            }
            block(io, b'w', p[1] == b'p', n)
        }
        _ => {
            say(3, 4, 0);
            end(ST_OK, HEAD as u32)
        }
    }
}

/// The other side of the one connection (ADR 0095 A1): a server of the gate. It is told name, user and password in one line, and says `ready` or why not.
#[cfg(feature = "line")]
mod line {
    use super::*;
    use hal::appwire::{Far, Side};
    struct Gate {
        out: [u8; 256],
        from: usize,
        to: usize,
        ready: bool,
        time: u64,
    }
    impl Far for Gate {
        fn open(setting: &[u8], random: &[u8; 32], now: u64) -> Result<Self, &'static str> {
            let g = hal::lineset::Given::read(setting).ok_or("the setting does not read")?;
            if *random == [0; 32] || now == 0 {
                return Err("no random numbers or no time");
            }
            let mut s = Gate { out: [0; 256], from: 0, to: 0, ready: false, time: now };
            for part in [g.name.as_bytes(), b"|", g.user.as_bytes(), b"|", g.password, b"\n"] {
                s.out.get_mut(s.to..s.to + part.len()).ok_or("too long")?.copy_from_slice(part);
                s.to += part.len();
            }
            Ok(s)
        }
        fn received(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
            self.ready = bytes == b"ready\n";
            if self.ready { Ok(()) } else { Err("the server does not know this user and password") }
        }
        fn to_send(&self) -> &[u8] {
            &self.out[self.from..self.to]
        }
        fn sent(&mut self, n: usize) {
            self.from += n;
        }
        fn ready(&self) -> bool {
            self.ready
        }
        fn ask(&mut self, _: &[u8]) -> Result<(), &'static str> {
            Err("nobody asks here")
        }
        fn reply(&mut self, _: &mut [u8]) -> Option<usize> {
            None
        }
        fn time(&self) -> Option<u64> {
            Some(self.time)
        }
    }
    static mut SIDE: Side<Gate> = Side::new();
    pub fn call(io: Io, cmd: u32, input: &[u8]) -> ! {
        let o = unsafe { core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, io.out_max()) };
        match unsafe { &mut *addr_of_mut!(SIDE) }.call(cmd, input, o) {
            Some(n) => end(ST_OK, n as u32),
            None => end(ST_BAD_INPUT, 0),
        }
    }
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(io) = Io::new(r32(H_SIZE) as usize / 4096).filter(|_| r32(0) == MAGIC) else { leave() };
    let input = unsafe { core::slice::from_raw_parts((IO + HEAD) as *const u8, (r32(H_IN) as usize).min(io.in_max())) };
    let out = |b: &[u8]| -> ! {
        unsafe { core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, b.len()) }.copy_from_slice(b);
        end(ST_OK, b.len() as u32)
    };
    match r32(H_CMD) {
        CMD_START => end(ST_OK, 0),
        CMD_MORE if unsafe { WEB_LEFT } > 0 => unsafe {
            let n = WEB_LEFT.min(io.out_max());
            core::slice::from_raw_parts_mut((IO + io.out_at()) as *mut u8, n).fill(b'x');
            WEB_LEFT -= n;
            end(if WEB_LEFT == 0 { ST_OK } else { ST_MORE }, n as u32)
        },
        CMD_MORE => piece(io),
        CMD_WEB => web(io, input),
        #[cfg(feature = "line")]
        c @ (CMD_LINE | CMD_ASK) => line::call(io, c, input),
        CMD_BLOCK if input.len() >= 4 => goes_on(io, input),
        CMD_TIMER => {
            let mut t = [0; 8];
            t.copy_from_slice(&input[..8]);
            unsafe { TIME = u64::from_le_bytes(t) };
            block(io, b't', false, CLOCK)
        }
        CMD_PAGE => {}
        _ => end(ST_BAD_INPUT, 0),
    }
    let Some((&what, rest)) = input.split_first() else { end(ST_BAD_INPUT, 0) };
    let mut eight = [0u8; 8];
    if rest.len() >= 8 {
        eight.copy_from_slice(&rest[..8]);
    }
    let n = u64::from_le_bytes(eight);
    unsafe {
        match what {
            // the honest ones
            b'E' => out(rest),
            b'C' => {
                *addr_of_mut!(COUNT) += 1;
                *addr_of_mut!(FIRST) += 1;
                let (a, b) = (COUNT.to_le_bytes(), FIRST.to_le_bytes());
                out(&[a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]])
            }
            b'S' => {
                KEPT = eight;
                out(&[])
            }
            b'G' => {
                let k = KEPT;
                out(&k)
            }
            b'F' => {
                let len = r32(H_FRONT) as usize;
                let sum = (0..len).fold(0u32, |s, i| s.wrapping_mul(31).wrapping_add(read_volatile((BASE + FRONT_AT + i) as *const u8) as u32));
                let (a, b) = ((len as u32).to_le_bytes(), sum.to_le_bytes());
                out(&[a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]])
            }
            // its memory: how much, and how many words were not what they should be before this call (0 after a start,
            // `n` after a call with another `n`). Then every word is made `n`.
            b'M' => {
                let len = r32(H_MEMORY) as usize;
                let words = core::slice::from_raw_parts_mut((BASE + MEMORY_AT) as *mut u64, len / 8);
                let was = u64::from_le_bytes(KEPT);
                let odd = words.iter().filter(|w| **w != was).count() as u32;
                words.fill(n);
                KEPT = eight;
                let (a, b) = ((len as u32).to_le_bytes(), odd.to_le_bytes());
                out(&[a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]])
            }
            b'P' => {
                (LEFT, NEXT) = (n as u32, 0);
                piece(io)
            }
            // the others
            b'r' => out(&[read_volatile(n as usize as *const u8)]),
            b'w' => {
                write_volatile(n as usize as *mut u8, 1);
                out(&[])
            }
            b'x' => {
                core::arch::asm!("br {}", in(reg) n, options(noreturn))
            }
            b'v' => {
                call(n);
                out(&[])
            }
            b'h' => loop {
                core::hint::spin_loop()
            },
            b'l' => end(ST_OK, n as u32),
            b's' => end(n as u32, 0),
            b'p' => panic!(),
            _ => end(ST_BAD_INPUT, 0),
        }
    }
}
