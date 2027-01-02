<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# unit-firmware

The skeleton of a sensor unit's firmware (backlog item B-2): bare-metal Rust, no operating system, no heap, heqk's own
secure channel. It has run on an **emulated** Cortex-A9 only. **No processor is chosen, no unit exists, and nothing here
is validated on hardware.**

| Part | What it is |
|---|---|
| `src/lib.rs` | The main loop, with all hardware behind the trait `Board`. No `unsafe` |
| `src/first.rs` | The first stage (backlog B-3, a skeleton): which image starts. It joins the rules and the store of `os/rf/sensor-update` to a signature check, which is the caller's. No `unsafe`, and no key |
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

## The first stage

`first.rs` reads two slots, asks the verifier about each, and starts an image that both signatures cover, or the recovery
image. The bench checks with the same libraries and the same signed message as heqk's own images, and with TEST keys.

```bash
tools/build/htp-probe/unit-firmware/bench-sign.sh z boot
```

The seventeen scenes, which the host tests play too: an image with one bit changed in its version counter, length, either
signature or body is refused; a new image runs on trial and is kept after a handshake and a self-test; an unconfirmed trial,
or a failed self-test, goes back; an older genuine image is not taken, and is not started when the kept one is damaged (the
recovery image is); one copy of the stored state is enough, and with none the recovery image starts.

**No image is run.** An image here is a few bytes, and a scene shows which one would be started. Not there: the jump into an
image, loading a bitstream, a recovery image, flash, and a place for the state that a running image cannot write. The layout
of a slot is a proposal.

## An update, from the offer to the trial

The main loop takes an offer, fetches the image a block at a time (`os/rf/image-fetch`, in a stream of its own) beside the
records, and compares its hash with the offer. The board stages it, and after a restart the first stage decides. Host tests,
over the real channel with TEST keys:

- kept after the next handshake, also with two blocks in three lost; given up after a failed self-test;
- an image with one bit changed arrives whole and is refused at the start; bytes that are not the offered ones are not staged;
- an older image and one too long are not fetched; another offer takes the place of the one under way;
- a break of the link does not start the fetch over.

On the emulated core, with the same channel and keys, one good image is fetched, started on trial and kept, and after it one
with a bit changed is fetched and refused at the start:

```bash
tools/build/htp-probe/unit-firmware/bench.sh z update
```

The slots and the state are in memory that outlasts the program's restart, in place of flash. No image is run here either:
the same firmware says it is the image that was chosen. `linked` is called at every handshake, and a board on trial tests itself there; how a unit tests itself is
not defined.

## The signature check

The signature check has a program of its own, `sign-zynq`, which checks made-up images signed with TEST keys
(`src/zynq/signed.rs`). Which key signs a unit's firmware is not decided.

```bash
tools/build/htp-probe/unit-firmware/bench-sign.sh z
```

The figures of all three programs are in section 5.1 of
[`RF_RECEIVER_FPGA_EXPANSION.md`](../../../../docs/hardware/RF_RECEIVER_FPGA_EXPANSION.md).

## Limits

- **The emulated board has no watchdog that restarts it.** When the loop may no longer feed one, the program starts itself
  again. A hang that never comes back to the loop is therefore not shown.
- **No random numbers.** The bench's are computed from a fixed text. A unit needs a hardware source, and without one it makes
  no call (shown on the host).
- **The boot counter is kept in memory**, so it starts over with the emulator. A unit needs storage that only counts up.
- **A handshake holds up the loop.** Nothing is acquired while it is computed, so a receiver's ring has to hold that long.
- **Register addresses are those of QEMU's models**, not checked against the maker's manual.
- No Ethernet, no receiver, no start from flash, no memory protection, and an update goes
  to memory.
- Times, rates and sizes in the bench are made up.
