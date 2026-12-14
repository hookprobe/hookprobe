// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0065 step 2: the frame ring between the kernel and a resident EL0 driver server.
//!
//! One page of header (`head` u32 at 0, `tail` u32 at 4) then `SLOTS` fixed slots of `SLOT_BYTES`
//! (`len` u16 at 0, the frame at 4..). The producer writes slot `head % SLOTS` then advances `head`; the consumer
//! reads slot `tail % SLOTS` then advances `tail`.
//!
//! **One producer and one consumer may run at the same time, on two cores** (M3.5: the Wi-Fi server on a worker
//! core). What makes that sound:
//! - each index word has one writer (`head`: the producer, `tail`: the consumer) and is read and written as one
//!   32-bit word through [`RingMem::load32`] / [`RingMem::store32`] (acquire / release on shared memory);
//! - the producer writes the slot before it publishes `head`, and never writes a slot the consumer may still read
//!   (`fill < SLOTS` against a `tail` that can only have moved forward since it was read);
//! - the consumer reads `head` once, copies the slot, then publishes `tail`.
//!
//! [`reset`] is not part of that: it writes both words, so only the supervisor calls it, with the other side
//! stopped. Memory that both cores touch at once must be a [`RawRing`] or the kernel's frame view; the `[u8]`
//! view is for a ring one thread owns (the synchronous excursions, tests).
//!
//! Every value written by the OTHER side is untrusted: the consumer re-checks the fill (`head - tail <= SLOTS`) and
//! each length (`<= FRAME_MAX` and the caller's buffer) and never reads outside a slot; a bad ring is resynced
//! (`tail = head`, counted) rather than trusted. The memory is reached through [`RingMem`] so the kernel can use it
//! over scattered physical frames and the server over its contiguous mapping. Pure; host-tested; fuzzed (`el0_ring`).

/// Slots per ring.
pub const SLOTS: usize = 32;
/// Bytes per slot (length word + frame).
pub const SLOT_BYTES: usize = 2048;
/// Header size (one page; only the first 8 bytes are used).
pub const HDR: usize = 0x1000;
/// The largest frame a slot carries.
pub const FRAME_MAX: usize = SLOT_BYTES - 4;
/// Bytes one ring occupies.
pub const RING_BYTES: usize = HDR + SLOTS * SLOT_BYTES;

/// Byte access to a ring's memory (offsets are within `0..RING_BYTES`).
pub trait RingMem {
    fn read(&self, off: usize, out: &mut [u8]);
    fn write(&mut self, off: usize, data: &[u8]);
    /// One index word (`off` is 0 or 4). A view of memory another core writes must override both with a single
    /// 32-bit access: acquire here, release in `store32`.
    fn load32(&self, off: usize) -> u32 {
        let mut b = [0u8; 4];
        self.read(off, &mut b);
        u32::from_le_bytes(b)
    }
    fn store32(&mut self, off: usize, v: u32) {
        self.write(off, &v.to_le_bytes());
    }
}

/// A ring in memory that another core may read and write at the same moment: reached through a raw pointer (no
/// reference to the bytes ever exists), index words as atomics.
pub struct RawRing {
    base: *mut u8,
}
// One endpoint may move to another thread; the ring protocol (one producer, one consumer) is the caller's contract.
unsafe impl Send for RawRing {}
impl RawRing {
    /// # Safety
    /// `base` is 4-byte aligned and valid for reads and writes of [`RING_BYTES`] for as long as the value lives.
    pub const unsafe fn new(base: *mut u8) -> Self {
        Self { base }
    }
    fn word(&self, off: usize) -> &core::sync::atomic::AtomicU32 {
        debug_assert!(off < HDR && off.is_multiple_of(4));
        // SAFETY: `new`'s contract (aligned, in bounds: the mask keeps the word inside the header page); an atomic
        // may be shared with another core.
        unsafe { core::sync::atomic::AtomicU32::from_ptr(self.base.add(off & (HDR - 4)).cast()) }
    }
}
impl RingMem for RawRing {
    fn read(&self, off: usize, out: &mut [u8]) {
        let n = out.len().min(RING_BYTES.saturating_sub(off));
        // SAFETY: bounded to the ring; volatile, because the other side may write these bytes meanwhile (what is
        // read is re-checked by the caller, never trusted).
        for (i, b) in out[..n].iter_mut().enumerate() {
            *b = unsafe { core::ptr::read_volatile(self.base.add(off + i)) };
        }
    }
    fn write(&mut self, off: usize, data: &[u8]) {
        let n = data.len().min(RING_BYTES.saturating_sub(off));
        for (i, b) in data[..n].iter().enumerate() {
            unsafe { core::ptr::write_volatile(self.base.add(off + i), *b) };
        }
    }
    fn load32(&self, off: usize) -> u32 {
        u32::from_le(self.word(off).load(core::sync::atomic::Ordering::Acquire))
    }
    fn store32(&mut self, off: usize, v: u32) {
        self.word(off).store(v.to_le(), core::sync::atomic::Ordering::Release);
    }
}

/// A contiguous ring (the server's view; tests).
impl RingMem for [u8] {
    fn read(&self, off: usize, out: &mut [u8]) {
        let n = out.len();
        out.copy_from_slice(&self[off..off + n]);
    }
    fn write(&mut self, off: usize, data: &[u8]) {
        self[off..off + data.len()].copy_from_slice(data);
    }
}

fn rd32<M: RingMem + ?Sized>(m: &M, off: usize) -> u32 {
    m.load32(off)
}
fn wr32<M: RingMem + ?Sized>(m: &mut M, off: usize, v: u32) {
    m.store32(off, v);
}

/// What one `pop` found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pop {
    Empty,
    /// A frame of this many bytes is in the caller's buffer.
    Frame(usize),
    /// The other side left the ring inconsistent (fill > SLOTS, or a length out of bounds): the ring was resynced
    /// (`tail = head`) and nothing was read.
    Bad,
}

/// Zero a ring (both indices and every slot's length word). Supervisor only, with the other side stopped.
pub fn reset<M: RingMem + ?Sized>(m: &mut M) {
    wr32(m, 0, 0);
    wr32(m, 4, 0);
    for s in 0..SLOTS {
        m.write(HDR + s * SLOT_BYTES, &[0, 0]);
    }
}

/// Frames waiting (0 when the indices are inconsistent; `pop` reports that as `Bad`).
pub fn pending<M: RingMem + ?Sized>(m: &M) -> usize {
    let fill = rd32(m, 0).wrapping_sub(rd32(m, 4)) as usize;
    if fill > SLOTS { 0 } else { fill }
}

/// Producer: append one frame. False when the ring is full, the frame is too big, or the indices are inconsistent
/// (the producer never writes over a slot the consumer may still own).
pub fn push<M: RingMem + ?Sized>(m: &mut M, frame: &[u8]) -> bool {
    let (head, tail) = (rd32(m, 0), rd32(m, 4));
    let fill = head.wrapping_sub(tail) as usize;
    if frame.len() > FRAME_MAX || fill >= SLOTS {
        return false;
    }
    let slot = HDR + (head as usize % SLOTS) * SLOT_BYTES;
    m.write(slot, &(frame.len() as u16).to_le_bytes());
    m.write(slot + 4, frame);
    wr32(m, 0, head.wrapping_add(1));
    true
}

/// Consumer: take one frame into `out`.
pub fn pop<M: RingMem + ?Sized>(m: &mut M, out: &mut [u8]) -> Pop {
    let (head, tail) = (rd32(m, 0), rd32(m, 4));
    let fill = head.wrapping_sub(tail) as usize;
    if fill == 0 {
        return Pop::Empty;
    }
    if fill > SLOTS {
        wr32(m, 4, head);
        return Pop::Bad;
    }
    let slot = HDR + (tail as usize % SLOTS) * SLOT_BYTES;
    let mut l = [0u8; 2];
    m.read(slot, &mut l);
    let len = u16::from_le_bytes(l) as usize;
    if len > FRAME_MAX || len > out.len() {
        wr32(m, 4, head);
        return Pop::Bad;
    }
    m.read(slot + 4, &mut out[..len]);
    wr32(m, 4, tail.wrapping_add(1));
    Pop::Frame(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec;

    #[test]
    fn frames_go_through_in_order_and_the_ring_wraps() {
        let mut r = vec![0u8; RING_BYTES];
        reset(&mut r[..]);
        let mut out = [0u8; FRAME_MAX];
        for round in 0..3u8 {
            for i in 0..SLOTS as u8 {
                assert!(push(&mut r[..], &[round, i, 7]));
            }
            assert!(!push(&mut r[..], &[0]), "full");
            assert_eq!(pending(&r[..]), SLOTS);
            for i in 0..SLOTS as u8 {
                assert_eq!(pop(&mut r[..], &mut out), Pop::Frame(3));
                assert_eq!(&out[..3], &[round, i, 7]);
            }
            assert_eq!(pop(&mut r[..], &mut out), Pop::Empty);
        }
    }
    #[test]
    fn a_full_size_frame_fits_one_byte_more_does_not() {
        let mut r = vec![0u8; RING_BYTES];
        assert!(push(&mut r[..], &[1u8; FRAME_MAX]));
        assert!(!push(&mut r[..], &[1u8; FRAME_MAX + 1]));
        let mut out = [0u8; FRAME_MAX];
        assert_eq!(pop(&mut r[..], &mut out), Pop::Frame(FRAME_MAX));
    }
    #[test]
    fn a_hostile_producer_cannot_make_the_consumer_over_read() {
        let mut r = vec![0u8; RING_BYTES];
        let mut out = [0u8; 1600];
        // a length past the slot
        assert!(push(&mut r[..], &[1, 2, 3]));
        r[HDR..HDR + 2].copy_from_slice(&0xffffu16.to_le_bytes());
        assert_eq!(pop(&mut r[..], &mut out), Pop::Bad);
        assert_eq!(pop(&mut r[..], &mut out), Pop::Empty, "resynced");
        // a length larger than the consumer's buffer
        assert!(push(&mut r[..], &[9u8; 2000]));
        assert_eq!(pop(&mut r[..], &mut out), Pop::Bad);
        // a head far ahead of the tail
        r[0..4].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(pending(&r[..]), 0);
        assert_eq!(pop(&mut r[..], &mut out), Pop::Bad);
        assert_eq!(pop(&mut r[..], &mut out), Pop::Empty);
    }
    /// M3.5a: a producer and a consumer on two threads, the ring far smaller than the traffic, so it runs full and
    /// empty many times. Every frame arrives once, in order, whole.
    #[test]
    fn one_producer_and_one_consumer_at_the_same_time() {
        const N: u32 = 200_000;
        let mem: &'static mut [u32] = vec![0u32; RING_BYTES / 4].leak();
        let base = mem.as_mut_ptr().cast::<u8>();
        let (mut tx, mut rx) = unsafe { (RawRing::new(base), RawRing::new(base)) };
        reset(&mut tx);
        let frame = |i: u32, buf: &mut [u8; 1500]| -> usize {
            let len = 4 + (i as usize * 37) % 1400;
            buf[..4].copy_from_slice(&i.to_le_bytes());
            for (k, b) in buf[4..len].iter_mut().enumerate() {
                *b = (i as usize + k) as u8;
            }
            len
        };
        let producer = std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            for i in 0..N {
                let len = frame(i, &mut buf);
                while !push(&mut tx, &buf[..len]) {
                    std::thread::yield_now();
                }
            }
        });
        let (mut out, mut want) = ([0u8; FRAME_MAX], [0u8; 1500]);
        let mut i = 0u32;
        while i < N {
            match pop(&mut rx, &mut out) {
                Pop::Frame(len) => {
                    assert_eq!(len, frame(i, &mut want), "frame {i}: length");
                    assert_eq!(&out[..len], &want[..len], "frame {i}: bytes");
                    i += 1;
                }
                Pop::Empty => std::thread::yield_now(),
                Pop::Bad => panic!("frame {i}: the ring was seen inconsistent"),
            }
        }
        producer.join().unwrap();
        assert_eq!(pop(&mut rx, &mut out), Pop::Empty);
        assert_eq!(pending(&rx), 0);
    }
    #[test]
    fn a_hostile_consumer_cannot_make_the_producer_overwrite() {
        let mut r = vec![0u8; RING_BYTES];
        // tail moved ahead of head by the other side: fill looks huge, push refuses
        r[4..8].copy_from_slice(&5u32.to_le_bytes());
        assert!(!push(&mut r[..], &[1]));
        reset(&mut r[..]);
        assert!(push(&mut r[..], &[1]));
    }
}
