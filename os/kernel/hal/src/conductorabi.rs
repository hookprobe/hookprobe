// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The kernel <-> EL0 `el0-harness` IO-page ABI, v0 (ADR 0071; the Conductor's harness as an EL0 excursion server).
//! The values are `conductor_core::abi`'s (the Conductor's PROPOSED ABI, C0); this module is where the kernel reads
//! them, as for `neuroabi` (the hal convention: one definition both sides check against). It holds only what crosses
//! the IO page: header offsets, sizes, commands, statuses and the event / action tags. The server's address range and
//! the loader wiring are not here yet (the kernel session's decision, after its metal batches; see
//! os/conductor/WORKER_CORE_SYNC.md, D3).
//!
//! Drift: the host test below reads `os/conductor/conductor-core/src/abi.rs` and fails on any difference, so a change
//! on either side is seen in CI (g1, host tests: heqk hal) before a kernel ever talks to a harness built from the
//! other.
//!
//! Header (little-endian u32 words): MAGIC "HQCN", CMD, IN_LEN, STATUS, OUT_LEN. IN at `IN_OFF`, OUT at `OUT_OFF`. One
//! command per excursion; the harness keeps its state in its own .bss between excursions. Everything the server
//! writes is untrusted input to EL1.

/// The server's address window (assigned by the kernel session, D3). QEMU: the crate's proposed base, free above
/// el0-neuro (ends 0xBE02_8000). CM5: the free gap of the GB5 user window between el0-neuro (ends 0x1_4028_8000) and
/// el0-hsh (0x1_4030_0000). Layout: image, then stack, then the IO region (`IO_SIZE` rounded up to whole pages).
pub const BASE_QEMU: usize = 0xBE80_0000;
pub const BASE_CM5: usize = 0x1_4029_0000;
pub const IMAGE_MAX: usize = 0x4_0000; // the server's text + rodata + .bss (~194 KiB today; 0x2_0000 overlapped the stack)
pub const STACK_OFF: usize = IMAGE_MAX;
pub const STACK_SIZE: usize = 0x8000;
pub const IO_OFF_WIN: usize = STACK_OFF + STACK_SIZE;
pub const IO_PAGES: usize = IO_SIZE.div_ceil(0x1000);
pub const WINDOW_END: usize = IO_OFF_WIN + IO_PAGES * 0x1000;
const _: () = assert!(BASE_CM5 >= 0x1_4028_8000 && BASE_CM5 + WINDOW_END <= 0x1_4030_0000, "el0-harness CM5 window overlaps el0-neuro / el0-hsh");
const _: () = assert!(BASE_QEMU >= 0xBE02_8000 && BASE_QEMU + WINDOW_END <= 0xBF00_0000, "el0-harness QEMU window");
const _: () = assert!(IO_PAGES == 6);

pub const MAGIC: u32 = u32::from_le_bytes(*b"HQCN");
pub const H_MAGIC: usize = 0;
pub const H_CMD: usize = 4;
pub const H_IN_LEN: usize = 8;
pub const H_STATUS: usize = 12;
pub const H_OUT_LEN: usize = 16;
pub const IN_OFF: usize = 0x40;
pub const IN_MAX: usize = 0x2800;
pub const OUT_OFF: usize = IN_OFF + IN_MAX;
pub const OUT_MAX: usize = 0x2800;
pub const IO_SIZE: usize = OUT_OFF + OUT_MAX;

/// IN = env ‖ job bytes. Resets the harness.
pub const CMD_LOAD: u32 = 1;
/// IN = encoded event (tag u8 + fields). OUT = encoded actions.
pub const CMD_EVENT: u32 = 2;

pub const ST_OK: u32 = 0;
pub const ST_BAD_INPUT: u32 = 1;
pub const ST_PANIC: u32 = 0xdead;

/// env = device_pk[32] policy[4] then, for tiers 1..=3: present u8, pk[32], egress[16], available u8, idle u8.
pub const ENV_LEN: usize = 32 + 4 + 3 * (1 + 32 + 16 + 1 + 1);

/// IN = env2 ‖ job bytes: as [`CMD_LOAD`], with an environment that also states this device's own worker core
/// (`Tier::P0`, Conductor KR-11 step 2, agreed 2026-12-07). Resets the harness.
pub const CMD_LOAD2: u32 = 3;
/// The environment of [`CMD_LOAD2`]: the [`ENV_LEN`] bytes, then the local slot in the same form (present u8,
/// pk[32], egress[16] all zero, available u8, idle u8).
pub const ENV2_LEN: usize = ENV_LEN + (1 + 32 + 16 + 1 + 1);

/// Event tags (first byte of a CMD_EVENT input).
pub mod ev {
    pub const START: u8 = 1;
    pub const SESSION_OPENED: u8 = 2;
    pub const SESSION_FAILED: u8 = 3;
    pub const SIGNED: u8 = 4;
    pub const SIGN_REFUSED: u8 = 5;
    pub const FRAME: u8 = 6;
    pub const TOOL_RESULT: u8 = 7;
    pub const TOOL_FAILED: u8 = 8;
    pub const TICK: u8 = 9;
    pub const CANCEL: u8 = 10;
    pub const TOOL_OUTCOME: u8 = 11;
}

/// Action tags (each action in a CMD_EVENT output).
pub mod act {
    pub const OPEN_SESSION: u8 = 1;
    pub const SIGN: u8 = 2;
    pub const START_LEASE: u8 = 3;
    pub const END_LEASE: u8 = 4;
    pub const SEND: u8 = 5;
    pub const RUN_TOOL: u8 = 6;
    pub const LEDGER: u8 = 7;
    pub const FINISHED: u8 = 8;
    pub const CLOSE_SESSION: u8 = 9;
    /// A proposal for the owner: the kernel stages it and never applies it (ADR 0053).
    pub const PROPOSE: u8 = 10;
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::format;

    const SRC: &str = include_str!("../../../conductor/conductor-core/src/abi.rs");

    fn has(needle: &str) -> bool {
        SRC.contains(needle)
    }

    /// The server crate's own window constants must equal the kernel's assignment (it maps exactly these pages).
    #[test]
    fn window_matches_the_server_crate() {
        const MAIN: &str = include_str!("../../../conductor/el0-harness/src/main.rs");
        assert!(MAIN.contains("const BASE: usize = 0xBE80_0000;") || MAIN.contains("const BASE_QEMU: usize = 0xBE80_0000;"),
            "el0-harness's QEMU base is not hal::conductorabi::BASE_QEMU");
        assert!(MAIN.contains(&format!("pub const IMAGE_MAX: usize = 0x{:x}_{:04x};", IMAGE_MAX >> 16, IMAGE_MAX & 0xffff)), "IMAGE_MAX drifted");
        assert!(MAIN.contains("pub const STACK_SIZE: usize = 0x8000;"), "STACK_SIZE drifted");
    }

    #[test]
    fn header_matches_the_conductor() {
        for line in [
            "pub const MAGIC: u32 = u32::from_le_bytes(*b\"HQCN\");",
            "pub const H_MAGIC: usize = 0;",
            "pub const H_CMD: usize = 4;",
            "pub const H_IN_LEN: usize = 8;",
            "pub const H_STATUS: usize = 12;",
            "pub const H_OUT_LEN: usize = 16;",
            "pub const IN_OFF: usize = 0x40;",
            "pub const IN_MAX: usize = 0x2800;",
            "pub const OUT_OFF: usize = IN_OFF + IN_MAX;",
            "pub const OUT_MAX: usize = 0x2800;",
            "pub const IO_SIZE: usize = OUT_OFF + OUT_MAX;",
            "pub const CMD_LOAD: u32 = 1;",
            "pub const CMD_EVENT: u32 = 2;",
            "pub const ST_OK: u32 = 0;",
            "pub const ST_BAD_INPUT: u32 = 1;",
            "pub const ST_PANIC: u32 = 0xdead;",
            "pub const ENV_LEN: usize = 32 + 4 + 3 * (1 + 32 + 16 + 1 + 1);",
            "pub const CMD_LOAD2: u32 = 3;",
            "pub const ENV2_LEN: usize = ENV_LEN + (1 + 32 + 16 + 1 + 1);",
        ] {
            assert!(has(line), "conductor_core::abi no longer has `{line}`: update hal::conductorabi with it");
        }
        // Every `pub const` there is one here (a new constant must be mirrored).
        let n = SRC.lines().filter(|l| l.starts_with("pub const ")).count();
        assert_eq!(n, 19, "conductor_core::abi has {n} top-level constants; hal::conductorabi mirrors 19");
    }

    #[test]
    fn event_tags_match_the_conductor() {
        for (tag, name) in [
            (ev::START, "Event::Start"),
            (ev::SESSION_OPENED, "Event::SessionOpened"),
            (ev::SESSION_FAILED, "Event::SessionFailed"),
            (ev::SIGN_REFUSED, "Event::SignRefused"),
            (ev::TOOL_FAILED, "Event::ToolFailed"),
            (ev::TICK, "Event::Tick"),
            (ev::CANCEL, "Event::Cancel"),
        ] {
            assert!(has(&format!("{tag} => {name}")), "event tag {tag} is not `{name}` in conductor_core::abi");
        }
        // The tags whose arms span several lines: the arm opens with the number.
        for tag in [ev::SIGNED, ev::FRAME, ev::TOOL_RESULT, ev::TOOL_OUTCOME] {
            assert!(has(&format!("        {tag} => {{")), "event tag {tag} has no arm in conductor_core::abi");
        }
        assert!(!has("        12 =>"), "conductor_core::abi has an event tag 12: mirror it in hal::conductorabi");
    }

    #[test]
    fn action_tags_match_the_conductor() {
        for (tag, name) in [
            (act::OPEN_SESSION, "Action::OpenSession"),
            (act::CLOSE_SESSION, "Action::CloseSession"),
            (act::SIGN, "Action::Sign"),
            (act::START_LEASE, "Action::StartLease"),
            (act::END_LEASE, "Action::EndLease"),
            (act::SEND, "Action::Send"),
            (act::RUN_TOOL, "Action::RunTool"),
            (act::PROPOSE, "Action::Propose"),
            (act::LEDGER, "Action::Ledger"),
            (act::FINISHED, "Action::Finished"),
        ] {
            let at = SRC.find(name).unwrap_or_else(|| panic!("conductor_core::abi has no `{name}`"));
            let next = &SRC[at..SRC.len().min(at + 120)];
            assert!(next.contains(&format!("w.u8({tag})?")), "`{name}` is not written as tag {tag} in conductor_core::abi");
        }
    }

    #[test]
    fn layout_is_consistent() {
        assert_eq!(OUT_OFF, IN_OFF + IN_MAX);
        assert!(H_OUT_LEN + 4 <= IN_OFF);
        assert_eq!(IO_SIZE, 0x40 + 2 * 0x2800);
        assert_eq!(ENV_LEN, 189);
        assert_eq!(ENV2_LEN, 240);
        assert_eq!(ENV2_LEN - ENV_LEN, (ENV_LEN - 36) / 3, "the local slot has the form of one remote slot");
        assert!(ENV2_LEN <= IN_MAX);
        assert!(CMD_LOAD2 != CMD_LOAD && CMD_LOAD2 != CMD_EVENT);
    }
}
