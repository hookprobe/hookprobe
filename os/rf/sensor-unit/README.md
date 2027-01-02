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
sends, in which order, and what it does when it cannot send. The program that seals and
sends these records on an emulated processor is
[`unit-firmware`](../../../tools/build/htp-probe/unit-firmware/README.md). The operator
approved ADR 0099 on 2027-01-02.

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

- **Bursts that wait leave together.** `Config::bursts_per_record` is the most bursts one
  record carries. When two or more bursts are the oldest things in the buffer they go out
  as one record with a list, which costs one record of the rate. So a unit that is behind
  catches up without sending more records, and a unit that keeps up sends each burst alone,
  byte for byte what it sent before. With 1 there are no lists. Bursts share a record only
  while they follow each other in the buffer, were made in the same gain state, unit of
  power and measurement uncertainty and under the same state of the clock, began in the
  order they were handed over, and lie within the 71 minutes a list's stretch can state.
  The record carries the time of its first burst, and each burst its start from there by
  the unit's monotonic counter. A set-up that asks for more bursts than the size limit
  holds is refused: 16 at 320 bytes, 28 at the layout's 512.

## What the tests show

Alone: the order on a new channel, numbering with no gap, first in first out, the periods,
the rate (the burst and the rate over ten seconds, exactly), and that 200,000 random
operations never lose track of an observation (each is sent, dropped or still held).

Lists (`tests/burst_lists.rs`): twenty bursts that wait leave as lists of eight, eight and
four, and the node reads back each burst's start, duration, frequency, width and power as
it was handed over; a unit that keeps up sends the same bytes with lists allowed as
without; with four records of rate, thirty waiting bursts all leave where one burst a
record leaves two; what ends a list (another kind of observation, another gain, unit,
uncertainty or clock state, a width the list cannot state, a burst that began earlier, a
stretch too long); a reading of a band's noise floor goes out as it was handed over, in a
record of its own, and so does a span that stays on air, with its time on air, its starts
and its period, while one the layout cannot state is refused when it is handed over; and the longest list is exactly the size limit. What lists do to
detection is measured in [`sensor-detect`](../sensor-detect/README.md): the link there
needs 17 records a second instead of 260.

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

## Commands from the node

`Unit::on_command` reads one command (`sensor-command`) and answers what the firmware may
do about it, or why not. It does nothing itself. A command is taken only when a channel is
open, it names this sensor and this boot, its number is above the last one taken in this
boot, and what it asks is inside the image's own tables (`Tables`): a band plan or gain
mode the image holds, an image not older than the running one. A refused command changes
nothing but a count.

**Time.** The node's time comes as the answer to one of the unit's heartbeats. The unit
knows when that heartbeat left and when the answer arrived, so the node wrote its time
somewhere between the two. The unit takes the middle and states a bound of the node's own
bound, half the round trip, and what its oscillator can have mismeasured of the round
trip. That bound holds wherever in the round trip the delay was, and needs no assumption
that the two directions take equally long. An answer to anything but the last heartbeat
of this channel, a second answer to one heartbeat, and an answer later than the image
allows are refused.

**A node without a date hands out its own clock** (source "node", ADR 0101 D6). That is enough to
compare its units with each other. It holds only as long as the channel it came over: a new channel
may mean that the node started again, with a new clock. So when a channel opens, the unit
drops that time, from the observations it still holds too. They keep the unit's monotonic time and arrive
with no other. A date is kept. The drift figure in the image then has to be the sum of the
unit's and the node's.

Ten simulated minutes each, with a made-up oscillator and link, the node stating its time
to within 20 ms, an image that states 100 ppm and allows a round trip of 50 ms. The unit
feeds each fix into an `evidence-time` clock and states that clock's time in its records.
Every fix and every time in every record the node took was checked against the true time
of the simulation:

| Oscillator | Node's clock off by | Delay each way, up to | Answers lost | Fixes the clock took | Widest bound stated | Largest error, as a share of its bound |
|---|---|---|---|---|---|---|
| exact | 0 | 0 | none | 600 of 600 | 20.1 ms | 0 % |
| 80 ppm fast | +15 ms | 6 ms | 68 of 600 | 98 | 24.1 ms | 74 % |
| 80 ppm slow | −15 ms | 6 ms | 52 of 600 | 101 | 24.6 ms | 75 % |
| 100 ppm fast | −20 ms | 20 ms | 216 of 600 | 37 | 37.6 ms | 96 % |
| 100 ppm slow | +20 ms | 20 ms | 216 of 600 | 36 | 30.3 ms | 96 % |

No stated time was outside its bound. The node stopped showing the unit's clock as
unsynchronised (OP-04) within 1.3 s of the first heartbeat and did not show it again.
Answers the clock did not take were no better than what it had.

**The bound rests on the drift figure in the image.** A test runs an oscillator ten times
worse than stated for an hour with no answer: the stated time is then 3.6 s off with a
stated bound of 0.36 s. No oscillator has been measured.

## Limits

- **Not firmware.** No processor is chosen, and there is no start-up code, driver, channel,
  watchdog or update verifier here. The skeleton `unit-firmware` calls this, in emulation.
- **Not the secure channel.** Records come out plain for the channel to seal. `link_up` and
  `link_down` are the caller's word.
- **Not measured on a processor.** It is checked to build for a 32-bit RISC-V target
  (`riscv32imac-unknown-none-elf`) and has run on an emulated Cortex-A9 as part of
  `unit-firmware`. No code size, stack bound or timing is recorded for this crate alone. A buffer slot holds a whole message: 320 bytes on a 64-bit host, so
  a unit with a buffer of 64 is about 20 KiB there.
- **Tested only against this workspace's own reader.** Both ends share one layout, which is
  a proposal. The tests show the two agree with each other and with the contract's rules,
  not that either works with a device.
- **No delivery guarantee.** A record that was sent and lost on the link is gone, and a
  list that is lost is all its bursts.
- **A list gives up each burst's own clock reading.** Its bursts are timed from the first
  one's by the unit's counter. A clock set again between two bursts of one list shows only
  in the next record.
- **The boot counter is taken as given.** It must come from storage on the unit that only
  counts up; one that goes back makes the node refuse everything the unit sends.
- **The command with the highest number uses up the numbers of its boot.** The unit keeps
  one number to refuse a replay. After a command numbered at the top it takes no command,
  a restart included, until it starts again by other means; it still sends. Only the
  unit's own node can send such a command.
- **A selection lasts until the unit starts again.** The unit comes up with what its image
  has, and the node has to ask again.
- **An offer of an update is checked against the running image only**, as an early refusal.
  The decision is the first stage's (`sensor-update`), on the image itself.
- **The time simulation is a simulation.** Delays are drawn evenly up to a limit, the
  oscillator's rate is constant, and the node's error is constant. A real link and a real
  oscillator do none of that.
- The record layout lives in `sensor-ingest`, which this crate depends on. If a unit is
  built, the layout belongs in a crate of its own that both use.
