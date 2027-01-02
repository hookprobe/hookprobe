<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# unit-firmware

The skeleton of a sensor unit's firmware (backlog item B-2): bare-metal Rust, no operating system, no heap, heqk's own
secure channel. It has run on an **emulated** Cortex-A9 only. **No processor is chosen, no unit exists, and nothing here
is validated on hardware.**

| Part | What it is |
|---|---|
| `src/lib.rs` | The main loop, with all hardware behind the trait `Board`. No `unsafe` |
| `src/frame.rs` | Datagrams over a serial line. Bench only: a unit uses UDP over Ethernet |
| `src/zynq/` | The bench program for QEMU's `xilinx-zynq-a9`. TEST keys, made-up random numbers, invented measurements. Needs the feature `zynq-bench`. All its `unsafe` is in `hw.rs` |
| `../src/bin/unit-node` | The node for it, on the build host: plays the scenes and fails if the firmware does not do what it is for |

Run it, with the pinned nightly's `cargo` (with `rust-src`) and `qemu-system-arm`:

```bash
tools/build/htp-probe/unit-firmware/bench.sh z
```

The host tests need no emulator:

```bash
cargo test --release --locked --manifest-path tools/build/htp-probe/Cargo.toml -p htp-probe -p unit-firmware
```

**CI runs neither.** This workspace is listed as built by hand (`tools/ci/g0_wiring.py`).

## What a run shows

1. The first call gets no answer; the unit waits and calls again.
2. A forged answer comes before the genuine one. It is refused and the genuine one opens the channel.
3. Records arrive. One of the unit's own records sent back to it, one with a bit changed, and noise are refused, and the
   channel stays open.
4. The node goes deaf and forgets the channel. The unit notices the silence, calls again, and the bursts that waited arrive
   as lists.
5. The firmware hangs on purpose. It starts again, and the next boot report says "watchdog".
6. The node tells it to start again, and the next boot report says "commanded".

## What was measured

The signature check has a program of its own, `sign-zynq`, which checks made-up images signed with TEST keys
(`src/zynq/signed.rs`). The firmware has no verifier, and which key signs a unit's firmware is not decided.

```bash
tools/build/htp-probe/unit-firmware/bench-sign.sh z
```

The figures of both are in section 5.1 of
[`RF_RECEIVER_FPGA_EXPANSION.md`](../../../../docs/hardware/RF_RECEIVER_FPGA_EXPANSION.md).

## Limits

- **The emulated board has no watchdog that restarts it.** When the loop may no longer feed one, the program starts itself
  again. A hang that never comes back to the loop is therefore not shown.
- **No random numbers.** The bench's are computed from a fixed text. A unit needs a hardware source, and without one it makes
  no call (shown on the host).
- **The boot counter is kept in memory**, so it starts over with the emulator. A unit needs storage that only counts up.
- **A handshake holds up the loop.** Nothing is acquired while it is computed, so a receiver's ring has to hold that long.
- **Register addresses are those of QEMU's models**, not checked against the maker's manual.
- No Ethernet, no receiver, no start from flash, no memory protection, and no update: a command that offers one is passed to
  the board, which does nothing with it.
- Times, rates and sizes in the bench are made up.
