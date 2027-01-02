// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_std]
//! Shared kernel<->userspace ABI: syscall numbers, trap-frame layout, cap structs.
//!
//! P0 placeholder — the real surface lands at P3 (SVC syscall boundary) and
//! P4 (IPC). Kept in the workspace now so the ring-0/ring-3 contract has a home
//! from the start and both sides depend on exactly one crate for it.

/// Syscall numbers (passed in x8 by convention on aarch64).
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syscall {
    Yield = 0,
    // P3/P4: IpcCall, IpcReplyRecv, CapCopy, CapRevoke, UntypedRetype, ...
}

// --- P3 calls: they name no capability. ---
pub const SYS_GETVAL: u64 = 2;
pub const SYS_HELLO: u64 = 3;
pub const SYS_PRINTVAL: u64 = 4;
pub const SYS_CAP_IDENTIFY: u64 = 5; // Identify(CPtr): the object type of a cap the caller holds
pub const SYS_EXIT_USER: u64 = 6; // an EL0 server returns control to the kernel
pub const SYS_DRIVER_REPORT: u64 = 7; // an EL0 driver reports a value it read from its device

// --- P12 syscall ABI: notification objects + capability pub-sub ---------------
// Numbers 8..15 are RESERVED for P11 (automation underlay). P12 owns 16..23.
// Every one is invoked on a CAPABILITY (a CPtr in x0) — the badge is stamped in
// the cap at mint time and is NEVER a syscall argument, so badge forgery is
// impossible by construction (see NOTIFICATIONS_PUBSUB.md). Only WAIT blocks, and
// only the caller — no syscall can block another task.
pub const SYS_SIGNAL: u64 = 16; // Signal(CPtr{W}): OR the cap's badge; never blocks
pub const SYS_WAIT: u64 = 17; // Wait(CPtr{R}): block until signalled; returns+clears the word
pub const SYS_POLL: u64 = 18; // Poll(CPtr{R}): non-blocking; returns+clears the word (0 = empty)
pub const SYS_PUBLISH: u64 = 19; // Publish(TopicCPtr{W}): non-blocking, O(subscribers)
pub const SYS_RECV: u64 = 20; // Recv(TopicCPtr{R}, sub_id): pop one bounded event
pub const SYS_SUBSCRIBE: u64 = 21; // Subscribe(TopicCPtr{R}): requires the R right (else refused)
pub const SYS_TASK_EXIT: u64 = 22; // scheduler-aware clean exit of the current scheduled TCB
pub const SYS_CAP_BADGE: u64 = 23; // reserved: read a cap's badge (kept for symmetry)

// --- R1 sync-IPC ABI (M5.0): cap-gated SYNCHRONOUS rendezvous over an Endpoint ------
// seL4-style Call/Recv/Reply. The Endpoint cap is a CPtr in x0, resolved from the
// CALLER's OWN per-TCB CSpace (CORE-2); CALL requires the W (send) right, RECV/REPLY
// require the R (receive) right. A missing / wrong-type / insufficient-rights cap fails
// CLOSED with RC_DENIED before any rendezvous. `SYS_EP_RECV` is named distinctly from
// the P12 topic `SYS_RECV = 20` (a different object) to avoid the number/name collision;
// it is the endpoint-object receive of the synchronous IPC path.
pub const SYS_CALL: u64 = 24; // Call(EpCPtr{W}, msg=x1): send msg + BLOCK until a REPLY; reply in x0
pub const SYS_EP_RECV: u64 = 25; // Recv(EpCPtr{R}): block until a CALL rendezvous; returns msg in x0
pub const SYS_REPLY: u64 = 26; // Reply(EpCPtr{R}, word=x1): wake the served caller with word; never blocks
// The register page of a server's device is read-only for it. These four write to it, each write checked against
// `hal::sdio::el0_may_write`; only the excursion of the server that holds the device has them (to all others: refused).
pub const SYS_DEV_WRITE: u64 = 27; // x0 = offset | width << 16 (1, 2, 4 bytes), x1 = value
pub const SYS_DEV_FILL: u64 = 28; // x0 = address of the bytes, x1 = their number (1..=512): into the data port, as words
pub const SYS_DEV_START: u64 = 29; // x0 = argument | command << 32: clear the status, set the argument, start the command
pub const SYS_DEV_SHAPE: u64 = 30; // x0 = block size | count << 16 | transfer mode << 32

// --- P12 return codes (in x0). RC_OK = 0 so a bare `0` return stays "success". --
pub const RC_OK: u64 = 0;
pub const RC_DENIED: u64 = 1; // authority absent (ungranted subscribe/signal) — fail CLOSED
pub const RC_EMPTY: u64 = 2; // nothing to receive (bounded queue empty / word 0)
pub const RC_REVOKED: u64 = 3; // stale (index,generation) — object was destroyed
pub const RC_NORESOURCE: u64 = 4; // table/quota exhausted, or a second concurrent waiter
pub const RC_BADARG: u64 = 5; // wrong object type / malformed CPtr

// --- Calls from inside a bounded excursion (ADR 0050 D5) -----------------------------
/// Every call number of this interface, and what EL0 gets for it inside a bounded excursion: `None` = served as usual,
/// `Some(x0)` = refused with this value. An excursion is code the kernel borrowed into its own flow. It has no thread
/// and no CSpace of its own, so a call that names a capability would be checked against the thread that ran last, and a
/// call that ends or blocks a thread would hit that one. Both kinds are refused. The value is what the call returns
/// when it finds nothing: identify and an unknown number give u64::MAX, poll gives the empty word.
/// The four writes of a server to its device are served before this table is asked, and only for the server that has one.
pub const EXCURSION_CALLS: [(u64, &str, Option<u64>); 21] = [
    (SYS_GETVAL, "getval", None),
    (SYS_HELLO, "hello", None),
    (SYS_PRINTVAL, "printval", None),
    (SYS_CAP_IDENTIFY, "cap_identify", Some(u64::MAX)),
    (SYS_EXIT_USER, "exit_user", None),
    (SYS_DRIVER_REPORT, "driver_report", None),
    (SYS_SIGNAL, "signal", Some(RC_DENIED)),
    (SYS_WAIT, "wait", Some(RC_DENIED)),
    (SYS_POLL, "poll", Some(0)),
    (SYS_PUBLISH, "publish", Some(RC_DENIED)),
    (SYS_RECV, "recv", Some(RC_DENIED)),
    (SYS_SUBSCRIBE, "subscribe", Some(RC_DENIED)),
    (SYS_TASK_EXIT, "task_exit", Some(RC_DENIED)),
    (SYS_CAP_BADGE, "cap_badge", Some(u64::MAX)),
    (SYS_CALL, "call", Some(RC_DENIED)),
    (SYS_EP_RECV, "ep_recv", Some(RC_DENIED)),
    (SYS_REPLY, "reply", Some(RC_DENIED)),
    (SYS_DEV_WRITE, "dev_write", Some(u64::MAX)),
    (SYS_DEV_FILL, "dev_fill", Some(u64::MAX)),
    (SYS_DEV_START, "dev_start", Some(u64::MAX)),
    (SYS_DEV_SHAPE, "dev_shape", Some(u64::MAX)),
];

/// The value a call from inside an excursion is refused with; `None` = it is served. A number that is not in the table
/// is refused.
pub fn excursion_refusal(num: u64) -> Option<u64> {
    EXCURSION_CALLS.iter().find(|c| c.0 == num).map_or(Some(u64::MAX), |c| c.2)
}
