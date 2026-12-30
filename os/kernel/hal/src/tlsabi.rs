// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The kernel <-> EL0 TLS server ABI (ADR 0050 D2 / ADR 0051). One shared IO region; every bounded
//! excursion carries ONE command. Shared by `el0-tlshost` and the kernel so the two cannot drift.
//!
//! Address space (both targets): the server image is linked at `base`; the kernel maps the heap, stack
//! and IO region at the fixed offsets below. QEMU base `0xA000_0000`; CM5 base `USER_VA_BASE + 0x8_0000`
//! (inside the 2 MiB GB5 user window, clear of the GEM stub's first pages).

pub const BASE_QEMU: usize = 0xA000_0000;
pub const BASE_CM5: usize = 0x1_4008_0000;
pub const IMAGE_MAX: usize = 0x8_0000; // 512 KiB for text+rodata+data+bss
pub const HEAP_OFF: usize = 0x8_0000;
pub const HEAP_SIZE: usize = 0xE_0000; // 896 KiB (talc) — 8 sessions
pub const STACK_OFF: usize = 0x16_0000;
pub const STACK_SIZE: usize = 0x1_0000;
pub const IO_OFF: usize = 0x17_0000;
pub const IO_SIZE: usize = 0x1_0000;
// CM5: BASE_CM5 + IO_OFF + IO_SIZE = USER_VA_BASE + 0x20_0000 — exactly the end of the 2 MiB window.
const _: () = assert!(0x8_0000 + IO_OFF + IO_SIZE <= 0x20_0000);
const _: () = assert!(HEAP_OFF + HEAP_SIZE <= STACK_OFF && STACK_OFF + STACK_SIZE <= IO_OFF);

// Header (little-endian), at the IO base.
pub const H_MAGIC: usize = 0; // u32 "HQTL"
pub const H_CMD: usize = 4; // u32 (in)
pub const H_CONN: usize = 8; // u32 (in) slot
pub const H_IN_LEN: usize = 12; // u32 (in)
pub const H_STATUS: usize = 16; // u32 (out)
pub const H_OUT_TLS: usize = 20; // u32 (out) bytes at OUT_TLS
pub const H_OUT_PLAIN: usize = 24; // u32 (out) bytes at OUT_PLAIN
pub const H_FLAGS: usize = 28; // u32 (out)
pub const H_UNIX_SECS: usize = 32; // u64 (in)
pub const H_ENT_LEN: usize = 40; // u32 (in) fresh entropy bytes at H_ENT
pub const H_ENT: usize = 48; // [u8; ENT_MAX] (in) — refreshed by the kernel every call
pub const ENT_MAX: usize = 256;
pub const MAGIC: u32 = u32::from_le_bytes(*b"HQTL");

pub const IN_OFF: usize = 0x200;
pub const IN_MAX: usize = 0x5E00; // ~23.5 KiB: one full TLS record + slack
pub const OUT_TLS_OFF: usize = 0x6000;
pub const OUT_TLS_MAX: usize = 0x7000;
pub const OUT_PLAIN_OFF: usize = 0xD000;
pub const OUT_PLAIN_MAX: usize = 0x3000;

/// Plaintext per SEND (one TLS record's worth; the kernel chunks larger responses).
pub const SEND_CHUNK: usize = 16 * 1024;
/// Concurrent TLS connections the server holds (a browser opens up to 6 per host + the SSE stream).
pub const SLOTS: usize = 8;

// Commands.
/// IN = [32-byte P-256 scalar][u16 n_certs]{[u16 len][DER]}* — builds the server config once.
pub const CMD_INIT: u32 = 1;
pub const CMD_OPEN: u32 = 2;
/// IN = ciphertext from the client. OUT_TLS = bytes to send; OUT_PLAIN = decrypted application data.
pub const CMD_RECV: u32 = 3;
/// IN = application plaintext (≤ SEND_CHUNK). OUT_TLS = records to send.
pub const CMD_SEND: u32 = 4;
/// OUT_TLS = close_notify (if the session got that far); the slot is freed.
pub const CMD_CLOSE: u32 = 5;
/// ADR 0050 D4 step 1: parse one HTTP/1.1 request (IN = the raw request bytes, plaintext) with the same
/// `httpreq::parse` the kernel used, IN THIS SERVER. OUT_PLAIN = the `HTTP_REC_LEN`-byte canonical record:
/// u32 flags (HF_*), u32 consumed, then 7 × (u32 offset, u32 length) into IN for path, query, session, body,
/// host, origin, csrf. The kernel rebuilds the request from ITS OWN copy of the bytes after bounds + UTF-8
/// checks — no HTTP parsing left in EL1. Works before INIT (plain-HTTP Mission Control).
pub const CMD_HTTP_PARSE: u32 = 6;
pub const HTTP_REC_LEN: usize = 64;
pub const HF_GET: u32 = 1;
pub const HF_POST: u32 = 2;
pub const HF_KEEP_ALIVE: u32 = 4;
pub const HF_SESSION: u32 = 8;

// Status codes.
pub const ST_OK: u32 = 0;
pub const ST_BAD_CMD: u32 = 1;
pub const ST_NO_SLOT: u32 = 2;
pub const ST_TLS_ERROR: u32 = 3;
pub const ST_TOO_BIG: u32 = 4;
pub const ST_NOT_INIT: u32 = 5;
pub const ST_PANIC: u32 = 6;
pub const ST_BAD_INIT: u32 = 7;
pub const ST_NOT_READY: u32 = 8;
/// CMD_HTTP_PARSE: the header block is not complete yet (read more).
pub const ST_HTTP_INCOMPLETE: u32 = 10;
/// CMD_HTTP_PARSE: not an acceptable HTTP/1.x request (answer 400 and close).
pub const ST_HTTP_BAD: u32 = 11;

// Flags (out).
pub const F_HANDSHAKE_DONE: u32 = 1;
pub const F_PEER_CLOSED: u32 = 2;
pub const F_CLOSED: u32 = 4;
/// The session's key exchange is the hybrid post-quantum X25519MLKEM768.
pub const F_PQ: u32 = 8;

/// ADR 0097 D5, cloud builds (feature `vmcert` of el0-tlshost). IN = the key (32 bytes), then the names with spaces between
/// them. OUT_PLAIN = the certificate request as text. Works before INIT, as the next one.
pub const CMD_CERT_REQUEST: u32 = 7;
/// IN = the public key (65 bytes), then a certificate as text. OUT_PLAIN = the certificate (DER), if it is for that key.
pub const CMD_CERT_ACCEPT: u32 = 8;
/// No request for these names, or not a certificate for this key.
pub const ST_CERT_REFUSED: u32 = 12;
