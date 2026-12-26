<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# sensor-unit

The telemetry side of a sensor unit's firmware: the part with no hardware in it. See the
workspace [README](../README.md).

Backlog item B-2 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) is the unit
firmware skeleton. Its acceptance is the handshake and record sealing on the unit's
processor, with code and stack size recorded; the handshake has a first emulated result in
[`RF_RECEIVER_FPGA_EXPANSION.md`](../../../docs/hardware/RF_RECEIVER_FPGA_EXPANSION.md).
**This crate does not meet that acceptance.** It is the piece before sealing: what the unit
sends, in which order, and what it does when it cannot send. The item is listed "after
0091", and ADR draft 0091 is not accepted.

Of the eight functions the operator's decision DEC-04 permits a unit, this covers bounded
buffering and the numbering and cadence of authenticated telemetry, and nothing else.

## What it does

```rust
let mut unit: Unit<64> = Unit::new(config, firmware, boot_counter, Reason::PowerOn, now_us)?;

unit.observe(time, &observation);     // never waits; a full buffer drops its oldest and counts it
unit.set_health(health);              // sent when it changes, and every health period

unit.link_up();                       // the caller's word that a handshake completed
while let Poll::Record { len, .. } = unit.poll(now, &mut buf) {
    // seal buf[..len] and send it
}
```

| Rule | From the telemetry contract |
|---|---|
| A full buffer drops the oldest observation and counts it; `observe` is bounded work whatever the link does | "The unit drops the oldest observations when its buffer is full and reports how many (never blocks acquisition, never grows a buffer)" |
| A heartbeat every period, with the drop count and the buffer's fill | "Heartbeat: fixed period" |
| Every record carries the key reference, the boot counter and a sequence number | "Identification" |
| The unit keeps the size and rate limits the node enforces | "A maximum record size and a maximum rate per sensor, enforced on both sides" |

Two choices the contract leaves open, made here:

- **Records are numbered when they leave, not when they are made.** So the numbers have no
  gaps: a gap the node sees is a loss on the link, and what the unit dropped is in the
  heartbeat. The two losses stay apart.
- **On every new channel the boot report goes first**, then the health as it stands and a
  heartbeat. There is no acknowledgement to say the node has them.

The order within one `poll` is: boot report, update status, health, heartbeat, oldest
observation. An observation carries the time it was made; the others the time they leave.

## What the tests show

Alone: the order on a new channel, numbering with no gap, first in first out, the periods,
the rate (the burst and the rate over ten seconds, exactly), and that 200,000 random
operations never lose track of an observation (each is sent, dropped or still held).

End to end against the node's table (`sensor-ingest`), one clock for both, made-up limits
of 320 bytes, 50 records a second and a burst of 20:

| Scene | Result |
|---|---|
| An hour through a clean link, eight observations a second | All 32,761 records taken; no condition at the node |
| The link down for 30 s, ten observations a second, a buffer of 64 | The node shows silence 3 s after the last record it took and hears the unit again as the link returns; the unit dropped 237 and the node's count of that is 237; no restart shown; the newest 6.3 s were kept |
| A link that loses one datagram in seven | 661 sent, 94 lost, 94 missing at the node; no drop reported |
| The unit starts again | The node shows a restart with its reason and takes the new numbers |

One thing the two ends do not get for free, measured over ten minutes with more to send than
the rate carries:

| Unit's clock | Unit's rate | Sent | Refused by the node for its rate |
|---|---|---|---|
| Same as the node's | 50, as the node | 30,019 | 0 |
| 1 % fast | 50, as the node | 30,319 | 300 |
| 1 % fast | 45 | 27,289 | 0 |

**The same limit on both sides is not enough.** A unit whose clock runs fast sends more than
the node's clock allows, and the excess is refused after it has left the buffer, so it is
lost. The unit has to be set below the node's rate by more than its clock can drift. By how
much is not decided, and no oscillator has been measured. A link that delays datagrams and
delivers them together would do the same; that is not modelled.

## Limits

- **Not firmware.** No processor is chosen, and there is no start-up code, driver, channel,
  watchdog or update verifier here. Nothing calls this.
- **Not the secure channel.** Records come out plain for the channel to seal. `link_up` and
  `link_down` are the caller's word.
- **Not measured on a processor.** It is checked to build for a 32-bit RISC-V target
  (`riscv32imac-unknown-none-elf`) and has never run on one. No code size, stack bound or
  timing is recorded. A buffer slot holds a whole message: 320 bytes on a 64-bit host, so
  a unit with a buffer of 64 is about 20 KiB there.
- **Tested only against this workspace's own reader.** Both ends share one layout, which is
  a proposal. The tests show the two agree with each other and with the contract's rules,
  not that either works with a device.
- **No delivery guarantee.** A record that was sent and lost on the link is gone.
- **The boot counter is taken as given.** It must come from storage on the unit that only
  counts up; one that goes back makes the node refuse everything the unit sends.
- **The commands the node may send a unit are not here.** The contract lists them; no layout
  exists for them.
- The record layout lives in `sensor-ingest`, which this crate depends on. If a unit is
  built, the layout belongs in a crate of its own that both use.
