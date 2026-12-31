// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench `ridtap` (backlog R0-1 and R0-3, never shipped): the two rings (`hal::ridtap`) and the calls `bt.rs` and
//! `cyw43.rs` make for each event they receive. Built on every target, so the QEMU gate feeds the rings through these
//! same calls. An event is cut to its received length, stamped and copied; nothing in it is read here.

use hal::ridtap::{escan_partial, le_meta, scan_over, Tap};

// SAFETY (all statics): core 0 only, never from an interrupt (ARCHITECTURE.md, concurrency invariant): the scans run
// at boot and in the AP loop, and so does the one consumer, `kernel/src/ridtap.rs`.
static mut TAP: Tap = Tap::new();
static mut BETWEEN: Option<fn()> = None;
/// `lost` of each ring at the end of its last pass: Bluetooth, Wi-Fi.
static mut LOST: [u32; 2] = [0; 2];
static mut TEST_TIME: Option<u64> = None;

pub fn tap() -> &'static mut Tap {
    unsafe { &mut *core::ptr::addr_of_mut!(TAP) }
}

/// Microseconds since the counter started: one monotonic clock for both sources.
fn now_us() -> u64 {
    if let Some(t) = unsafe { TEST_TIME } {
        return t;
    }
    let (t, f): (u64, u64);
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", "mrs {}, cntfrq_el0", out(reg) t, out(reg) f, options(nomem, nostack)) };
    (t as u128 * 1_000_000 / f.max(1) as u128) as u64
}

/// Self-test only: stamp events with `t` instead of the clock.
pub fn test_time(t: Option<u64>) {
    unsafe { TEST_TIME = t };
}

/// Called after each Bluetooth event: the boot scan blocks until it is over, so the ring is emptied from inside it.
pub fn between(f: Option<fn()>) {
    unsafe { BETWEEN = f };
}

/// `bt.rs`: one HCI event packet as received, from the event code on. Only LE Meta events are queued.
pub fn hci(packet: &[u8]) {
    let Some(event) = le_meta(packet) else { return };
    tap().bt.push(event, now_us());
    if let Some(f) = unsafe { BETWEEN } {
        f();
    }
}

/// `bt.rs`: when the scan began; it asks `over` before each packet (`hal::ridtap::SCAN_US`).
pub struct ScanTime(u64);

impl ScanTime {
    pub fn begin() -> Self {
        Self(now_us())
    }
    pub fn over(&self) -> bool {
        scan_over(self.0, now_us())
    }
}

/// `cyw43.rs`: a `WLC_E_ESCAN_RESULT` event at `ev` of `rx`, `received` bytes of which are this frame's. Only partial
/// results are queued.
pub fn escan(rx: &[u8], ev: usize, status: u32, received: usize) {
    if let Some(result) = escan_partial(rx, ev, status, received) {
        tap().wifi.push(result, now_us());
    }
}

/// A scan pass of one source is over (backlog R0-4 and U-6); `whole` = the scan ran to its end. A pass that lost an event
/// in the ring is marked as not whole here. **No driver calls this yet:** passes can be compared only when each looks at
/// the same channels, and today's scans do not (Bluetooth scans once at boot, ARI picks its channels anew each time).
pub fn pass_end(bluetooth: bool, whole: bool) {
    let (t, now) = (tap(), now_us());
    unsafe {
        if bluetooth {
            LOST[0] = t.bt.end_pass(whole, LOST[0], now);
        } else {
            LOST[1] = t.wifi.end_pass(whole, LOST[1], now);
        }
    }
}
