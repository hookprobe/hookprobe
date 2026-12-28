// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The storage service's window and call ABI, version 1 (kernel `storsvc.rs` <-> an EL0 storage service).
//! Bench feature `storsvc` only, never shipped. It answers `docs/storage/kernel-interface-requirements.md`:
//! K6 (block access for an isolated service, one volume per capability), K7 (datagrams on a port the service
//! owns) and K8 (the execution model: an event loop).
//!
//! **One call is one step of the event loop.** The kernel calls the service when a datagram arrived, a block
//! request completed or the deadline the service asked for has passed. The call does a bounded amount of work and
//! returns: datagrams to send, block requests to submit, the next deadline. The service keeps its state in its own
//! memory between calls; a fault or an overrun costs the service (the kernel restores its signed image and it starts
//! again from what is on the volume), never the kernel.
//!
//! **The service owns nothing but its window.** Bulk data lives in the window's block buffers; a request names
//! buffers by index and blocks by number INSIDE the volume. The kernel copies every count and descriptor out of the
//! shared page once, validates the copy, and only then acts on it (so a service cannot change a request between
//! the check and the use), and it never follows a pointer from the service.
//!
//! Everything is little-endian. Layout of the IO region (`IO_OFF` from the window base):
//! - the control page (`CTRL_*`): the header, then the four descriptor tables;
//! - the packet area: `RX_SLOTS` receive slots, then `TX_SLOTS` send slots, `PKT_SLOT` bytes each;
//! - the block area: `BLK_BUFS` buffers of `BLOCK` bytes.

/// The CM5 storage volume (operator 2026-12-16): its MBR entry (type 0xDD, any of the four) and its HQSTORV1 label,
/// both read from the medium by the eMMC driver itself (`arch_aarch64::emmc::Emmc::admit_store`).
pub use boot_abi::modelvol::{find_store, store_label, PTYPE_STORE, STORE_LABEL};
pub const BASE_QEMU: usize = 0xB400_0000;
/// CM5 (bench `storsvc`): the fourth private 2 MiB block of el0-stor's own address space (arch `storwin`); the shared
/// global window's two blocks are full and el0-httplens has the third.
pub const BASE_CM5: usize = 0x1_4060_0000;
/// Code + rodata + data + .bss.
pub const IMAGE_MAX: usize = 0x10_0000;
pub const STACK_OFF: usize = IMAGE_MAX;
/// 128 KiB. 64 KiB overflowed once the command core took chunks in parts (hsp-core #2369: a larger `Core` and
/// deeper frames); the page below the stack is not mapped, so an overflow is a contained fault, not corruption.
pub const STACK_SIZE: usize = 0x2_0000;
pub const IO_OFF: usize = STACK_OFF + STACK_SIZE;

/// The storage block: 4 KiB (HPSF's block; 8 sectors of 512 B).
pub const BLOCK: usize = 4096;
pub const RX_SLOTS: usize = 8;
pub const TX_SLOTS: usize = 8;
/// One UDP payload from a 1500-byte frame fits (1472 B IPv4, 1452 B IPv6).
pub const PKT_SLOT: usize = 2048;
pub const PKT_MAX: usize = 1472;
pub const BLK_BUFS: usize = 32;
/// Block requests one call may submit, and completions one call may receive.
pub const REQ_MAX: usize = 32;

pub const CTRL_SIZE: usize = 0x1000;
pub const PKT_OFF: usize = CTRL_SIZE;
pub const PKT_SIZE: usize = (RX_SLOTS + TX_SLOTS) * PKT_SLOT;
pub const BLK_OFF: usize = PKT_OFF + PKT_SIZE;
pub const BLK_SIZE: usize = BLK_BUFS * BLOCK;
pub const IO_SIZE: usize = BLK_OFF + BLK_SIZE;
pub const WINDOW_END: usize = IO_OFF + IO_SIZE;
const _: () = assert!(IO_SIZE % 0x1000 == 0 && PKT_SIZE % 0x1000 == 0);

pub const fn rx_slot(i: usize) -> usize {
    PKT_OFF + i * PKT_SLOT
}
pub const fn tx_slot(i: usize) -> usize {
    PKT_OFF + (RX_SLOTS + i) * PKT_SLOT
}
pub const fn blk_buf(i: usize) -> usize {
    BLK_OFF + i * BLOCK
}

// ---- the control page ---------------------------------------------------------------------------------------------
pub const MAGIC: u32 = u32::from_le_bytes(*b"HQST");
/// 2: a datagram may name an HTP v2 session instead of a UDP peer ([`Dgram::session`]).
pub const ABI_VERSION: u32 = 2;
pub const H_MAGIC: usize = 0;
pub const H_VERSION: usize = 4;
/// Out: `ST_*`. The kernel writes `ST_PANIC` before the call; a service that returns without setting it has failed.
pub const H_STATUS: usize = 8;
/// In: why the service is called (`EV_*`, any combination).
pub const H_EVENTS: usize = 12;
/// In: monotonic milliseconds.
pub const H_NOW_MS: usize = 16;
/// Out: call me again at this time even if nothing else happens (`NO_DEADLINE` = no timer).
pub const H_DEADLINE_MS: usize = 24;
/// In: the volume's size in blocks, and a stable identity for it (0 blocks = no volume attached).
pub const H_VOL_BLOCKS: usize = 32;
pub const H_VOL_ID: usize = 40;
/// In: datagrams received (`RX_DESC`), block requests completed (`DONE`).
pub const H_N_RX: usize = 48;
pub const H_N_DONE: usize = 52;
/// Out: datagrams to send (`TX_DESC`), block requests to submit (`REQ`).
pub const H_N_TX: usize = 56;
pub const H_N_REQ: usize = 60;
/// In: block requests the kernel still holds for this service (submitted, not yet completed).
pub const H_IN_FLIGHT: usize = 64;

/// Out: what the service asks the kernel for (`WANT_*`).
pub const H_WANT: usize = 68;
/// Fresh entropy, please: delivered with [`EV_SEED`] in a later call, at most once per [`SEED_MIN_INTERVAL_S`].
pub const WANT_SEED: u32 = 1;
/// In: wall-clock time, milliseconds since 1970 (0 when the kernel does not know it), and what it is worth
/// (`WALL_*`). The monotonic `H_NOW_MS` starts again at every restart; a time that must outlive one (a snapshot
/// lock, a schedule) uses this, and only when `WALL_SYNCED` is set.
pub const H_WALL_MS: usize = 72;
pub const H_WALL_FLAGS: usize = 80;
/// The kernel has a wall time (from the board's clock at least).
pub const WALL_KNOWN: u32 = 1;
/// The wall time was set from the network time source: it may be used for locks and schedules.
pub const WALL_SYNCED: u32 = 2;
const _: () = assert!(H_WANT + 4 <= H_WALL_MS && H_WALL_FLAGS + 4 <= H_SEED);

/// Out: what the service tells the kernel about (`NOTE_*`). The kernel zeroes the page before every call, so a
/// service that writes nothing tells nothing.
pub const H_NOTES: usize = 0x54;
/// One device replaced or deleted at least `hsp_core::MASS_CHANGE` DIFFERENT objects in the current window
/// (`hsp_core::Activity::objects`: one object saved 300 times is 1; operator 2026-12-15: an event only, it stops
/// nothing). Told once per device and window. The device, then what it changed in the window, then the estimate of
/// different objects.
pub const NOTE_MASS: u32 = 1;
pub const H_MASS_DEVICE: usize = 0x58;
pub const H_MASS_REPLACED: usize = 0x60;
pub const H_MASS_DELETED: usize = 0x64;
pub const H_MASS_CREATED: usize = 0x68;
pub const H_MASS_OBJECTS: usize = 0x6C;
/// In: how many different objects make a mass change (0 = the core's own `hsp_core::MASS_CHANGE`, 100, a starting
/// value). The kernel holds it so it can be tuned without a new service; the gate uses a small one.
pub const H_MASS_LEAST: usize = 0x70;
/// Out, at every call: the uploads that have not committed, and the blocks their staged chunks hold
/// (`hsp_core::Core::staged`, a count in the service's memory). 0 and 0 without an open store. For the status page only.
pub const H_STAGED_UPLOADS: usize = 0x74;
pub const H_STAGED_BLOCKS: usize = 0x78;
const _: () = assert!(H_WALL_FLAGS + 4 <= H_NOTES && H_NOTES + 4 <= H_MASS_DEVICE && H_MASS_LEAST + 4 <= H_STAGED_UPLOADS);
const _: () = assert!(H_STAGED_UPLOADS + 4 <= H_STAGED_BLOCKS && H_STAGED_BLOCKS + 8 <= H_SEED);

/// In, valid only when [`EV_SEED`] is set: `SEED_LEN` bytes of fresh entropy from the kernel's source, for the
/// service's own DRBG (K9). The kernel wipes them from the page when the call returns.
pub const H_SEED: usize = 0x80;
pub const SEED_LEN: usize = 48;
/// A service that asks more often than this is refused (it is not a way to drain the hardware source).
pub const SEED_MIN_INTERVAL_S: u64 = 60;
const _: () = assert!(H_WANT + 4 <= H_SEED && H_SEED + SEED_LEN <= 0x100);

pub const RX_DESC: usize = 0x100;
pub const TX_DESC: usize = 0x200;
pub const DONE: usize = 0x300;
pub const REQ: usize = 0x400;
pub const DGRAM_LEN: usize = 24;
pub const DONE_LEN: usize = 8;
pub const REQ_LEN: usize = 24;
const _: () = assert!(RX_DESC + RX_SLOTS * DGRAM_LEN <= TX_DESC && TX_DESC + TX_SLOTS * DGRAM_LEN <= DONE);
const _: () = assert!(DONE + REQ_MAX * DONE_LEN <= REQ && REQ + REQ_MAX * REQ_LEN <= CTRL_SIZE);

pub const EV_START: u32 = 1; // the first call after a load or a reset: no state survived
pub const EV_DATAGRAM: u32 = 2;
pub const EV_BLOCK: u32 = 4;
pub const EV_DEADLINE: u32 = 8;
/// `H_SEED` holds fresh entropy: with every start if the source gave any, and after `WANT_SEED`.
/// A service that was started without it has no entropy and must generate nothing (fail closed).
pub const EV_SEED: u32 = 16;

pub const ST_OK: u32 = 0;
pub const ST_BAD_ABI: u32 = 1;
pub const ST_PANIC: u32 = 0xFFFF_FFFF;
pub const NO_DEADLINE: u64 = u64::MAX;

/// A datagram's addressing (the payload is in the slot with the descriptor's index). IPv4 in v1: `addr[..4]`,
/// the rest zero. `iface` is the port it arrived on, and the port an answer leaves by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Dgram {
    pub addr: [u8; 16],
    pub port: u16,
    pub len: u16,
    pub iface: u8,
    pub v6: bool,
}

/// `iface` of a datagram that is a storage frame of an HTP v2 session (spec section 11; K7 after ADR 0078
/// amendment 1), not a UDP datagram: no interface has this number.
pub const IFACE_SESSION: u8 = 0xFE;

impl Dgram {
    /// A storage frame of HTP v2 session `slot`/`gen` of `device`, the kernel's number for the key the session's
    /// handshake proved. The kernel's channel opens and seals the records; the service sees the frames only, and
    /// an answer to this descriptor goes back into the same session (never to an address).
    pub const fn session(device: u64, slot: u8, gen: u32, len: u16) -> Dgram {
        let d = device.to_le_bytes();
        let g = gen.to_le_bytes();
        let addr = [d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7], g[0], g[1], g[2], g[3], 0, 0, 0, 0];
        Dgram { addr, port: slot as u16, len, iface: IFACE_SESSION, v6: false }
    }
    /// `(device, slot, gen)` if this names a session.
    pub fn as_session(&self) -> Option<(u64, u8, u32)> {
        if self.iface != IFACE_SESSION || self.v6 || self.port > u8::MAX as u16 {
            return None;
        }
        let a = &self.addr;
        let device = u64::from_le_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
        Some((device, self.port as u8, u32::from_le_bytes([a[8], a[9], a[10], a[11]])))
    }
    pub fn encode(&self, out: &mut [u8]) {
        out[..DGRAM_LEN].fill(0);
        out[..16].copy_from_slice(&self.addr);
        out[16..18].copy_from_slice(&self.port.to_le_bytes());
        out[18..20].copy_from_slice(&self.len.to_le_bytes());
        out[20] = self.iface;
        out[21] = self.v6 as u8;
    }
    /// None: a length past the payload limit, or a flag that is not 0 or 1.
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < DGRAM_LEN || b[21] > 1 {
            return None;
        }
        let len = u16::from_le_bytes([b[18], b[19]]);
        if len as usize > PKT_MAX {
            return None;
        }
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&b[..16]);
        Some(Self { addr, port: u16::from_le_bytes([b[16], b[17]]), len, iface: b[20], v6: b[21] == 1 })
    }
}

pub const OP_READ: u8 = 1;
pub const OP_WRITE: u8 = 2;
/// Returns only when the device has confirmed every earlier write of this service.
pub const OP_FLUSH: u8 = 3;

/// A block request: `count` blocks from block `lba` of the volume, to or from the buffers `buf .. buf + count`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct BlkReq {
    /// The service's own tag, returned in the completion.
    pub id: u32,
    pub op: u8,
    pub buf: u8,
    pub count: u16,
    pub lba: u64,
}

/// Why the kernel refuses a request (the request is completed with `BLK_BAD_REQUEST` or `BLK_RANGE`, never run).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Op,
    Buffers,
    Range,
}

impl BlkReq {
    pub fn encode(&self, out: &mut [u8]) {
        out[..REQ_LEN].fill(0);
        out[..4].copy_from_slice(&self.id.to_le_bytes());
        out[4] = self.op;
        out[5] = self.buf;
        out[6..8].copy_from_slice(&self.count.to_le_bytes());
        out[8..16].copy_from_slice(&self.lba.to_le_bytes());
    }
    pub fn decode(b: &[u8]) -> Self {
        Self {
            id: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            op: b[4],
            buf: b[5],
            count: u16::from_le_bytes([b[6], b[7]]),
            lba: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
        }
    }
    /// The kernel's check, on its own copy of the request, against the volume the service holds (`vol_blocks`).
    /// Nothing outside the volume and nothing outside the block buffers can be named.
    pub fn check(&self, vol_blocks: u64) -> Result<(), Refusal> {
        match self.op {
            OP_FLUSH => Ok(()),
            OP_READ | OP_WRITE => {
                let n = self.count as usize;
                if n == 0 || self.buf as usize >= BLK_BUFS || n > BLK_BUFS - self.buf as usize {
                    return Err(Refusal::Buffers);
                }
                match self.lba.checked_add(n as u64) {
                    Some(end) if end <= vol_blocks => Ok(()),
                    _ => Err(Refusal::Range),
                }
            }
            _ => Err(Refusal::Op),
        }
    }
}

pub const BLK_OK: u32 = 0;
/// Outside the volume.
pub const BLK_RANGE: u32 = 1;
/// The MEDIUM says this block cannot be read or written (eMMC: the card's uncorrectable-ECC status; USB mass
/// storage: sense key MEDIUM ERROR). Nothing else: the storage engine counts such a block lost and repairs it.
pub const BLK_DEVICE: u32 = 2;
/// The device did not answer this request: a timeout, or a bus error the kernel's bounded retries did not clear.
/// Nothing is lost; the same request may be sent again later (the engine's `IoError::Unavailable`).
pub const BLK_UNAVAILABLE: u32 = 3;
/// The device is gone; outstanding requests fail with this.
pub const BLK_REMOVED: u32 = 4;
/// Malformed (unknown operation, buffers out of range).
pub const BLK_BAD_REQUEST: u32 = 5;
/// The volume is read-only for this service, or the device cannot confirm a flush.
pub const BLK_REFUSED: u32 = 6;

pub fn done_encode(id: u32, status: u32, out: &mut [u8]) {
    out[..4].copy_from_slice(&id.to_le_bytes());
    out[4..8].copy_from_slice(&status.to_le_bytes());
}
pub fn done_decode(b: &[u8]) -> (u32, u32) {
    (u32::from_le_bytes([b[0], b[1], b[2], b[3]]), u32::from_le_bytes([b[4], b[5], b[6], b[7]]))
}

// ---- datagram framing (the kernel's side; pure, so it is host-tested) ---------------------------------------------

/// The UDP payload of an IPv4 Ethernet frame addressed to `(our_ip, port)`: `(source address, source port, payload)`.
/// None: not IPv4 UDP for that port, a fragment, a bad length, a bad header checksum or a bad UDP checksum.
pub fn udp4_in<'a>(f: &'a [u8], our_ip: &[u8; 4], port: u16) -> Option<([u8; 4], u16, &'a [u8])> {
    if f.len() < 42 || f[12] != 0x08 || f[13] != 0x00 || f[14] >> 4 != 4 || f[23] != 17 || f[30..34] != our_ip[..] {
        return None;
    }
    let ihl = ((f[14] & 0x0f) as usize) * 4;
    let tot = u16::from_be_bytes([f[16], f[17]]) as usize;
    if ihl < 20 || tot < ihl + 8 || 14 + tot > f.len() || u16::from_be_bytes([f[20], f[21]]) & 0x3fff != 0 {
        return None;
    }
    if crate::inet_csum(&f[14..14 + ihl], 0) != 0 {
        return None;
    }
    let u = 14 + ihl;
    let ulen = u16::from_be_bytes([f[u + 4], f[u + 5]]) as usize;
    if u16::from_be_bytes([f[u + 2], f[u + 3]]) != port || ulen < 8 || ulen != tot - ihl || ulen - 8 > PKT_MAX {
        return None;
    }
    let seg = &f[u..u + ulen];
    let (src, dst) = ([f[26], f[27], f[28], f[29]], [f[30], f[31], f[32], f[33]]);
    if (seg[6] != 0 || seg[7] != 0) && crate::inet_csum(seg, crate::pseudo_sum(&src, &dst, 17, ulen as u16)) != 0 {
        return None;
    }
    Some((src, u16::from_be_bytes([f[u], f[u + 1]]), &seg[8..]))
}

/// Who a datagram goes to and from, at layer 2 and 3.
pub struct Udp4Path<'a> {
    pub dst_mac: &'a [u8; 6],
    pub src_mac: &'a [u8; 6],
    pub src_ip: &'a [u8; 4],
    pub dst_ip: &'a [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub ident: u16,
}

/// Build the Ethernet + IPv4 + UDP frame for `payload` into `out`; returns its length (None: it does not fit).
pub fn udp4_out(p: &Udp4Path<'_>, payload: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = 42 + payload.len();
    if payload.len() > PKT_MAX || out.len() < n {
        return None;
    }
    out[0..6].copy_from_slice(p.dst_mac);
    out[6..12].copy_from_slice(p.src_mac);
    out[12] = 0x08;
    out[13] = 0x00;
    out[14] = 0x45;
    out[15] = 0;
    out[16..18].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
    out[18..20].copy_from_slice(&p.ident.to_be_bytes());
    out[20] = 0x40; // DF: QUIC does its own path MTU discovery
    out[21] = 0;
    out[22] = 64;
    out[23] = 17;
    out[24] = 0;
    out[25] = 0;
    out[26..30].copy_from_slice(p.src_ip);
    out[30..34].copy_from_slice(p.dst_ip);
    let c = crate::inet_csum(&out[14..34], 0);
    out[24..26].copy_from_slice(&c.to_be_bytes());
    out[34..36].copy_from_slice(&p.src_port.to_be_bytes());
    out[36..38].copy_from_slice(&p.dst_port.to_be_bytes());
    out[38..40].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    out[40] = 0;
    out[41] = 0;
    out[42..n].copy_from_slice(payload);
    let c = crate::inet_csum(&out[34..n], crate::pseudo_sum(p.src_ip, p.dst_ip, 17, (8 + payload.len()) as u16));
    out[40..42].copy_from_slice(&(if c == 0 { 0xffff } else { c }).to_be_bytes());
    Some(n)
}

/// The largest UDP payload in one IPv6 frame of 1500 bytes.
pub const PKT_MAX6: usize = 1452;

fn pseudo_sum6(src: &[u8; 16], dst: &[u8; 16], l4len: u16) -> u32 {
    let mut s = 17u32 + l4len as u32;
    for c in src.chunks_exact(2).chain(dst.chunks_exact(2)) {
        s += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    s
}

/// The UDP payload of an Ethernet + IPv6 frame addressed to `our_ip`:`port`, with its source address and port.
/// UDP must follow the IPv6 header directly (no extension header, so no fragment), the lengths must agree and the
/// checksum, which IPv6 makes mandatory, must be present and right.
pub fn udp6_in<'a>(f: &'a [u8], our_ip: &[u8; 16], port: u16) -> Option<([u8; 16], u16, &'a [u8])> {
    if f.len() < 62 || f[12] != 0x86 || f[13] != 0xdd || f[14] >> 4 != 6 || f[20] != 17 || f[38..54] != our_ip[..] {
        return None;
    }
    let plen = u16::from_be_bytes([f[18], f[19]]) as usize;
    if plen < 8 || 54 + plen > f.len() {
        return None;
    }
    let seg = &f[54..54 + plen];
    let ulen = u16::from_be_bytes([seg[4], seg[5]]) as usize;
    if u16::from_be_bytes([seg[2], seg[3]]) != port || ulen != plen || ulen - 8 > PKT_MAX6 {
        return None;
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&f[22..38]);
    if (seg[6] == 0 && seg[7] == 0) || crate::inet_csum(seg, pseudo_sum6(&src, our_ip, ulen as u16)) != 0 {
        return None;
    }
    Some((src, u16::from_be_bytes([seg[0], seg[1]]), &seg[8..]))
}

/// Where an IPv6 datagram goes and from whom.
pub struct Udp6Path<'a> {
    pub dst_mac: &'a [u8; 6],
    pub src_mac: &'a [u8; 6],
    pub src_ip: &'a [u8; 16],
    pub dst_ip: &'a [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
}

/// Build the Ethernet + IPv6 + UDP frame for `payload` into `out`; returns its length (None: it does not fit).
pub fn udp6_out(p: &Udp6Path<'_>, payload: &[u8], out: &mut [u8]) -> Option<usize> {
    let n = 62 + payload.len();
    if payload.len() > PKT_MAX6 || out.len() < n {
        return None;
    }
    let ulen = (8 + payload.len()) as u16;
    out[0..6].copy_from_slice(p.dst_mac);
    out[6..12].copy_from_slice(p.src_mac);
    out[12] = 0x86;
    out[13] = 0xdd;
    out[14..18].copy_from_slice(&[0x60, 0, 0, 0]);
    out[18..20].copy_from_slice(&ulen.to_be_bytes());
    out[20] = 17;
    out[21] = 64;
    out[22..38].copy_from_slice(p.src_ip);
    out[38..54].copy_from_slice(p.dst_ip);
    out[54..56].copy_from_slice(&p.src_port.to_be_bytes());
    out[56..58].copy_from_slice(&p.dst_port.to_be_bytes());
    out[58..60].copy_from_slice(&ulen.to_be_bytes());
    out[60] = 0;
    out[61] = 0;
    out[62..n].copy_from_slice(payload);
    let c = crate::inet_csum(&out[54..n], pseudo_sum6(p.src_ip, p.dst_ip, ulen));
    out[60..62].copy_from_slice(&(if c == 0 { 0xffff } else { c }).to_be_bytes());
    Some(n)
}

/// The peers a service may answer: who sent it a datagram that passed the packet path, within `PEER_SECS`.
/// A service cannot send to an address that never wrote to it (v1: the node answers, it does not call out), so a
/// compromised service is not a traffic source of its own.
pub const PEERS: usize = 16;
pub const PEER_SECS: u64 = 120;

#[derive(Clone, Copy)]
pub struct Peer {
    /// An IPv6 peer: its address is `ip6`, and it is answered from `local`, the address it wrote to.
    pub v6: bool,
    pub ip6: [u8; 16],
    pub local: [u8; 16],
    pub ip: [u8; 4],
    pub port: u16,
    pub iface: u8,
    pub mac: [u8; 6],
    pub seen: u64,
    pub used: bool,
}
pub const PEER0: Peer = Peer { v6: false, ip6: [0; 16], local: [0; 16], ip: [0; 4], port: 0, iface: 0, mac: [0; 6], seen: 0, used: false };

pub struct PeerTable(pub [Peer; PEERS]);

impl PeerTable {
    pub const fn new() -> Self {
        Self([PEER0; PEERS])
    }
    /// Note a sender (its own slot, a free or expired one, else the one seen longest ago).
    pub fn note(&mut self, ip: [u8; 4], port: u16, iface: u8, mac: [u8; 6], now_s: u64) {
        let t = &mut self.0;
        let live = |p: &Peer| p.used && now_s.saturating_sub(p.seen) < PEER_SECS;
        let i = t
            .iter()
            .position(|p| p.used && !p.v6 && p.ip == ip && p.port == port && p.iface == iface)
            .or_else(|| t.iter().position(|p| !live(p)))
            .unwrap_or_else(|| (0..PEERS).min_by_key(|&i| t[i].seen).unwrap_or(0));
        t[i] = Peer { ip, port, iface, mac, seen: now_s, used: true, ..PEER0 };
    }
    /// The layer-2 address to answer `(ip, port)` on `iface`, if that peer wrote to the service recently.
    pub fn lookup(&self, ip: &[u8; 4], port: u16, iface: u8, now_s: u64) -> Option<[u8; 6]> {
        self.0.iter().find(|p| p.used && !p.v6 && p.ip == *ip && p.port == port && p.iface == iface && now_s.saturating_sub(p.seen) < PEER_SECS).map(|p| p.mac)
    }
}

impl PeerTable {
    /// Note an IPv6 sender and the address of ours it wrote to (the same slot rule as [`PeerTable::note`]).
    pub fn note6(&mut self, ip6: [u8; 16], port: u16, iface: u8, mac: [u8; 6], local: [u8; 16], now_s: u64) {
        let t = &mut self.0;
        let live = |p: &Peer| p.used && now_s.saturating_sub(p.seen) < PEER_SECS;
        let i = t
            .iter()
            .position(|p| p.used && p.v6 && p.ip6 == ip6 && p.port == port && p.iface == iface)
            .or_else(|| t.iter().position(|p| !live(p)))
            .unwrap_or_else(|| (0..PEERS).min_by_key(|&i| t[i].seen).unwrap_or(0));
        t[i] = Peer { v6: true, ip6, local, port, iface, mac, seen: now_s, used: true, ..PEER0 };
    }
    /// The layer-2 address to answer the IPv6 peer `(ip6, port)` on `iface`, and the source address to answer from.
    pub fn lookup6(&self, ip6: &[u8; 16], port: u16, iface: u8, now_s: u64) -> Option<([u8; 6], [u8; 16])> {
        self.0.iter().find(|p| p.used && p.v6 && p.ip6 == *ip6 && p.port == port && p.iface == iface && now_s.saturating_sub(p.seen) < PEER_SECS).map(|p| (p.mac, p.local))
    }
}
impl Default for PeerTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_fits_and_tables_do_not_overlap() {
        assert_eq!(IO_SIZE, 0x1000 + 0x8000 + 0x2_0000);
        assert!(tx_slot(TX_SLOTS - 1) + PKT_SLOT == BLK_OFF);
        assert!(blk_buf(BLK_BUFS - 1) + BLOCK == IO_SIZE);
    }

    #[test]
    fn a_session_descriptor_round_trips_and_is_never_a_udp_peer() {
        let d = Dgram::session(0x1122_3344_5566_7788, 5, 0xA0B0_C0D0, 1369);
        let mut b = [0u8; DGRAM_LEN];
        d.encode(&mut b);
        let back = Dgram::decode(&b).unwrap();
        assert_eq!(back, d);
        assert_eq!(back.as_session(), Some((0x1122_3344_5566_7788, 5, 0xA0B0_C0D0)));
        let udp = Dgram { addr: [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], port: 7443, len: 3, iface: 0, v6: false };
        assert_eq!(udp.as_session(), None);
        assert_eq!(Dgram { v6: true, ..d }.as_session(), None);
    }

    #[test]
    fn request_check_keeps_a_service_inside_its_volume_and_buffers() {
        let r = |op, buf, count, lba| BlkReq { id: 1, op, buf, count, lba };
        assert_eq!(r(OP_READ, 0, 1, 0).check(100), Ok(()));
        assert_eq!(r(OP_WRITE, 31, 1, 99).check(100), Ok(()));
        assert_eq!(r(OP_WRITE, 0, 32, 68).check(100), Ok(()));
        assert_eq!(r(OP_FLUSH, 200, 9, u64::MAX).check(0), Ok(())); // a flush names nothing
        assert_eq!(r(OP_READ, 0, 1, 100).check(100), Err(Refusal::Range));
        assert_eq!(r(OP_READ, 0, 2, 99).check(100), Err(Refusal::Range));
        assert_eq!(r(OP_READ, 0, 1, u64::MAX).check(100), Err(Refusal::Range)); // no wrap past the end
        assert_eq!(r(OP_READ, 32, 1, 0).check(100), Err(Refusal::Buffers));
        assert_eq!(r(OP_READ, 31, 2, 0).check(100), Err(Refusal::Buffers));
        assert_eq!(r(OP_READ, 0, 0, 0).check(100), Err(Refusal::Buffers));
        assert_eq!(r(OP_READ, 255, 65535, 0).check(100), Err(Refusal::Buffers));
        assert_eq!(r(0, 0, 1, 0).check(100), Err(Refusal::Op));
        assert_eq!(r(9, 0, 1, 0).check(100), Err(Refusal::Op));
        assert_eq!(r(OP_READ, 0, 1, 0).check(0), Err(Refusal::Range)); // no volume attached
    }

    #[test]
    fn descriptors_round_trip_and_refuse_bad_lengths() {
        let d = Dgram { addr: [10, 99, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], port: 50123, len: 1472, iface: 1, v6: false };
        let mut b = [0u8; DGRAM_LEN];
        d.encode(&mut b);
        assert_eq!(Dgram::decode(&b), Some(d));
        b[18..20].copy_from_slice(&1473u16.to_le_bytes());
        assert_eq!(Dgram::decode(&b), None);
        b[18..20].copy_from_slice(&10u16.to_le_bytes());
        b[21] = 2;
        assert_eq!(Dgram::decode(&b), None);
        let q = BlkReq { id: 0xdead_beef, op: OP_WRITE, buf: 3, count: 4, lba: 0x1_0000_0001 };
        let mut b = [0u8; REQ_LEN];
        q.encode(&mut b);
        assert_eq!(BlkReq::decode(&b), q);
        let mut b = [0u8; DONE_LEN];
        done_encode(7, BLK_DEVICE, &mut b);
        assert_eq!(done_decode(&b), (7, BLK_DEVICE));
    }

    #[test]
    fn udp_frames_round_trip_and_bad_ones_are_refused() {
        let (a, b, am, bm) = ([10, 99, 0, 7], [10, 99, 0, 1], [2, 0, 0, 0, 0, 7], [2, 0, 0, 0, 0, 1]);
        let mut f = [0u8; 1600];
        let p = Udp4Path { dst_mac: &bm, src_mac: &am, src_ip: &a, dst_ip: &b, src_port: 40000, dst_port: 7443, ident: 9 };
        let n = udp4_out(&p, b"hello storage", &mut f).unwrap();
        assert_eq!(udp4_in(&f[..n], &b, 7443), Some((a, 40000, &b"hello storage"[..])));
        assert_eq!(udp4_in(&f[..n], &b, 7444), None); // another port
        assert_eq!(udp4_in(&f[..n], &a, 7443), None); // not to us
        let mut g = f;
        g[50] ^= 1; // payload bit flip: the UDP checksum refuses it
        assert_eq!(udp4_in(&g[..n], &b, 7443), None);
        let mut g = f;
        g[22] = 63; // header changed, checksum not
        assert_eq!(udp4_in(&g[..n], &b, 7443), None);
        let mut g = f;
        g[20] = 0x20; // more fragments
        assert_eq!(udp4_in(&g[..n], &b, 7443), None);
        assert_eq!(udp4_in(&f[..n - 1], &b, 7443), None); // truncated
        assert!(udp4_out(&p, &[0u8; PKT_MAX + 1], &mut f).is_none());
        assert_eq!(udp4_out(&p, &[0u8; PKT_MAX], &mut f), Some(1514));
    }

    #[test]
    fn udp6_frames_round_trip_and_bad_ones_are_refused() {
        let a: [u8; 16] = [0xfd, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
        let b: [u8; 16] = [0xfd, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let (am, bm) = ([2, 0, 0, 0, 0, 7], [2, 0, 0, 0, 0, 1]);
        let mut f = [0u8; 1600];
        let p = Udp6Path { dst_mac: &bm, src_mac: &am, src_ip: &a, dst_ip: &b, src_port: 40000, dst_port: 7443 };
        let n = udp6_out(&p, b"hello storage", &mut f).unwrap();
        assert_eq!(n, 62 + 13);
        assert_eq!(udp6_in(&f[..n], &b, 7443), Some((a, 40000, &b"hello storage"[..])));
        assert_eq!(udp6_in(&f[..n], &b, 7444), None); // another port
        assert_eq!(udp6_in(&f[..n], &a, 7443), None); // not to us
        let mut g = f;
        g[70] ^= 1; // payload bit flip
        assert_eq!(udp6_in(&g[..n], &b, 7443), None);
        let mut g = f;
        g[30] ^= 1; // source address changed: the pseudo-header no longer matches
        assert_eq!(udp6_in(&g[..n], &b, 7443), None);
        let mut g = f;
        g[60] = 0;
        g[61] = 0; // no checksum: not allowed over IPv6
        assert_eq!(udp6_in(&g[..n], &b, 7443), None);
        let mut g = f;
        g[20] = 44; // a fragment header first
        assert_eq!(udp6_in(&g[..n], &b, 7443), None);
        let mut g = f;
        g[19] = g[19].wrapping_add(1); // IPv6 payload length and UDP length disagree
        assert_eq!(udp6_in(&g[..n + 1], &b, 7443), None);
        assert_eq!(udp6_in(&f[..n - 1], &b, 7443), None); // truncated
        assert!(udp6_out(&p, &[0u8; PKT_MAX6 + 1], &mut f).is_none());
        assert_eq!(udp6_out(&p, &[0u8; PKT_MAX6], &mut f), Some(1514));
        // the two families do not read each other's frames
        let p4 = Udp4Path { dst_mac: &bm, src_mac: &am, src_ip: &[10, 99, 0, 7], dst_ip: &[10, 99, 0, 1], src_port: 40000, dst_port: 7443, ident: 1 };
        let n4 = udp4_out(&p4, b"v4", &mut f).unwrap();
        assert_eq!(udp6_in(&f[..n4], &b, 7443), None);
    }
    #[test]
    fn ipv6_peers_are_kept_apart_from_ipv4_ones_and_answered_from_the_address_they_wrote_to() {
        let a6: [u8; 16] = [0xfd, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
        let ours: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut t = PeerTable::new();
        t.note6(a6, 40000, 0, [2, 0, 0, 0, 0, 7], ours, 100);
        assert_eq!(t.lookup6(&a6, 40000, 0, 150), Some(([2, 0, 0, 0, 0, 7], ours)));
        assert_eq!(t.lookup6(&a6, 40001, 0, 150), None);
        assert_eq!(t.lookup6(&a6, 40000, 0, 100 + PEER_SECS), None);
        // an IPv4 peer whose four bytes equal the start of nothing here: the families never match each other
        assert_eq!(t.lookup(&[0xfd, 0, 0x99, 0], 40000, 0, 150), None);
        t.note([0, 0, 0, 0], 40000, 0, [2; 6], 150);
        assert_eq!(t.lookup6(&[0; 16], 40000, 0, 151), None);
    }
    #[test]
    fn a_service_answers_only_peers_that_wrote_to_it_recently() {
        let mut t = PeerTable::new();
        t.note([10, 99, 0, 7], 40000, 0, [2, 0, 0, 0, 0, 7], 100);
        assert_eq!(t.lookup(&[10, 99, 0, 7], 40000, 0, 150), Some([2, 0, 0, 0, 0, 7]));
        assert_eq!(t.lookup(&[10, 99, 0, 7], 40001, 0, 150), None); // another port
        assert_eq!(t.lookup(&[10, 99, 0, 7], 40000, 1, 150), None); // another interface
        assert_eq!(t.lookup(&[203, 0, 113, 9], 40000, 0, 150), None); // never wrote
        assert_eq!(t.lookup(&[10, 99, 0, 7], 40000, 0, 100 + PEER_SECS), None); // too long ago
        for i in 0..PEERS as u8 {
            t.note([10, 99, 1, i], 1, 0, [2, 0, 0, 0, 1, i], 200 + i as u64);
        }
        assert_eq!(t.lookup(&[10, 99, 0, 7], 40000, 0, 201), None); // its slot was reused (it had expired)
        t.note([10, 99, 2, 2], 1, 0, [2; 6], 230); // table full of live peers: the one seen longest ago goes
        assert_eq!(t.lookup(&[10, 99, 1, 0], 1, 0, 231), None);
        assert!(t.lookup(&[10, 99, 1, 1], 1, 0, 231).is_some() && t.lookup(&[10, 99, 2, 2], 1, 0, 231).is_some());
    }
}

// el0-stor's whole window (image, stack, control, packets, block buffers) fits its one 2 MiB block on the CM5.
const _: () = assert!(WINDOW_END <= 0x20_0000);
