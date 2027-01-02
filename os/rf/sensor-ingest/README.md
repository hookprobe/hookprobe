<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# sensor-ingest

The decision core of the sensor-ingest service: one record from a sensor unit in, one
verdict out. See the workspace [README](../README.md).

Backlog item I-1 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) asks for a
service that "accepts authentic records; rejects replayed, out-of-quota and malformed ones;
never blocks the packet path", first with unit tests and a fuzz target. This crate is that
level only, and only the part with no kernel in it. The operator approved ADR draft
`rf-sensing` on 2027-01-02; it is not yet an ADR in force. This code follows it and the
[trust-boundary document](../../../docs/hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md) as
they stand.

## Where it sits

The trust-boundary document's zone E. The kernel's secure channel opens a datagram from an
enrolled sensor and hands over the plain record, saying whose channel it came through. This
code reads it and answers. The kernel writes the evidence; this code writes none and holds
no key.

```rust
let mut table: Ingest<4> = Ingest::new(limits)?;           // limits: no default, see below
table.enroll(slot, key_ref, Some(measurement), now_us);    // the caller's decision

match table.on_record(slot, bytes, now_us) {
    Verdict::Accepted(a) => { /* a.record: validated fields; a.raised: conditions it made true */ }
    Verdict::Refused(why) => { /* why.class(), why.condition() */ }
}
table.tick(now_us, |slot| { /* this sensor has just gone silent */ });
let happened = table.take_events(slot);                    // OP-02, OP-08, OP-14, each once
```

## What is checked, in order

| Step | Refusal | Shows |
|---|---|---|
| The slot holds an enrolled sensor | `NotEnrolled` | Nothing; counted |
| The record is within the size limit | `TooLarge` | OP-08 |
| The sensor is within its rate. Every record past this point spends from it, taken or not | `OverRate` | OP-08 |
| The record can be read | `Truncated`, `UnknownVersion`, `UnknownType`, `Malformed` | Nothing; counted |
| It names the sensor whose channel it came through | `WrongSensor` | OP-02 |
| Its boot counter is not below the sensor's current one | `OldBoot` | OP-02 |
| Its sequence number was not taken, and is less than 64 behind the highest taken | `Duplicate`, `TooOld` | OP-02 |

A record that is refused changes nothing the table knows about the sensor.

"Authentic" here means the last three rows, on top of the caller's word that the channel
opened the datagram. The channel's cryptography is not in this crate.

## Conditions

The schema's closed list
([`RF_EVIDENCE_AND_ALERT_SCHEMA.md`](../../../docs/architecture/RF_EVIDENCE_AND_ALERT_SCHEMA.md),
section 4). The table reports the fact; opening an operational alert is the kernel's.

| Condition | Set by | Ends with |
|---|---|---|
| OP-01 silent | `tick`, when no record was taken for longer than the heartbeat limit | The next record taken |
| OP-02 telemetry refused | A wrong sensor, a replay, or a datagram the caller says the channel could not open | Read once with `take_events` |
| OP-03 measurement differs | A boot report whose measurement is not the enrolled one | A boot report that matches |
| OP-04 clock unsynchronised | A record with no time source, no bound, or a bound above the limit | A record within the limit |
| OP-05, 06, 07, 09, 10, 11, 13 | The bits of a health record | The next health record without the bit |
| OP-08 records dropped | A size or rate refusal here, or a heartbeat whose drop count rose | Read once with `take_events` |
| OP-12 reception degraded | Never set here: it is found from observations | — |
| OP-14 restarted | The first record of a boot after an earlier one | Read once with `take_events` |

However many records are refused, OP-02 and OP-08 show once per read. The counts are in
`stats`.

## The record layout

Version 0, **a proposal**. The telemetry contract says what a record carries, not where; the
layout in the crate documentation makes that concrete enough to test. `encode` writes it and
`decode` reads it, and what one writes the other reads back as the same record.

The unit does not label its own data: whether an observation is identifying is decided here
from its kind (a broadcast message is; a band aggregate, a burst, a list of bursts, a
noise floor and a span are not). Raw samples are not a record type.

An observation is one of six kinds: a band aggregate, one burst, one broadcast message, a
list of bursts, a noise floor, or a span that stays on air.

A **span** (kind 6) is a stretch of the band that was occupied over the observation's
window, as `steady-detector` measures one: centre and width are the observation's, its
value is the span's mean level, and the detail is 12 bytes: the level over the floor in
hundredths of a decibel; the share of the window it was on air, 0 to 1,000 per mille, or
65,535 for "not measured" (a span seen for the first time has no measurement yet); one
byte of flags, of which bit 0 says the receiver was at full scale; a reserved byte; how
many times it came on; and its period in microseconds, 0 for none. The reader refuses a
share above 1,000, a flag it does not know, a period as long as the window or stated
from fewer than two starts, and starts or a period beside an unmeasured share. The
table raises no condition from a span; the rules for what stays on air are applied in
[`sensor-detect`](../sensor-detect/README.md).

A **noise floor**. A noise floor is the level of a band when nothing
transmits, as the unit estimates it over the observation's window: the floor is the
observation's value, and the detail is the share of the window the band was measured in,
1 to 1,000 per mille (a receiver that scans is not on one band all the time). The reader
refuses a share of 0 or above 1,000. The table raises no condition from a floor: whether
reception is degraded needs a calibrated range and a time, which
[`sensor-detect`](../sensor-detect/README.md) takes from its set-up.

A **list of bursts** A list holds 1 to 28 bursts of 16 bytes each (start within the list's
stretch, duration, centre frequency, width, power), in the order they began; 28 is what the
longest record of 512 bytes has room for, and a limit of 320 bytes allows 16. The common
fields of the observation are then of the list as a whole: the band its bursts lie in, the
stretch from the record's time to the last burst's end, the strongest burst's power; gain
state, unit of power and measurement uncertainty are one for all its bursts. The reader
refuses a list with no burst, part of a burst, a burst of no length, frequency or width, a
burst that ends outside the stretch, and a burst that began before the one before it.
Why a list at all is measured in [`sensor-detect`](../sensor-detect/README.md).

A broadcast message names its protocol in one byte: 1 for a Remote ID payload, 2 for a DJI
DroneID payload. Any other value is refused. The record names no sender.

## What the tests show

Against a simulated unit (`tests/simulated_unit.rs`), with made-up limits of 320 bytes,
50 records a second and a burst of 20:

| Scene | Result |
|---|---|
| An ordinary hour: 25,561 records of every kind | All taken; no condition, no happening |
| A recording of 151 records played again | All refused; the table unchanged; OP-02 shown once |
| Two records held back out of 101 | The one 10 late is taken; the one 80 late is refused |
| A restart, then the earlier boot's records | The restart shows once with its reason; the earlier records are refused |
| A record of one sensor through another's channel | Refused there; still taken through its own |
| One sensor sends 2,000 records a second for ten seconds | 519 taken, 19,481 refused; another sensor's 50 records all taken |
| 1,000 records over the size limit | Refused unread; the rate is not spent |
| 60,000 records, about half of them damaged or repeated | 30,046 taken, none twice; a refused one never changed the table |

`rf-fuzz` holds the same properties as a check for any input, with twelve seeds;
`tools/fuzz/heqk-rf` has its libFuzzer target.

## Limits

- **Not the service.** No EL0 entry, no channel, no row in the supervisor table. Nothing in
  the kernel calls this.
- **No unit exists.** The simulated unit writes records with this crate's own writer, so the
  tests show the table against the layout, not against a device.
- **The layout is not accepted.** The kernel owner fixes record formats. Not every field the
  schema lists for an observation is in it: sample rate and calibration age are not.
- **The limits are not set.** The contract leaves size and rate to bench measurement.
  `Limits` has no default.
- **"Never blocks the packet path" is not shown here.** Each call reads at most 512 bytes
  once, on fixed storage, and waits for nothing. That the service cannot stall forwarding is
  backlog item I-2, by fault injection.
- **A far boot counter shuts a sensor out.** The counter only goes up, so one record with a
  counter far ahead makes every real boot after it an older boot. Only a faulty or dishonest
  unit can send one, and enrolling the sensor again is the way back. Tested as it is.
- **A sensor's flood spends its own rate.** Records refused after the rate check (unreadable,
  replayed) still spent from it, so a unit that sends rubbish can starve its own good
  records. It cannot touch another sensor's.
- **Not run under QEMU or on a CM5.**

## For the documents this follows

Found while building; nothing is changed in them.

- The closed list has no condition for a record that cannot be read, or for a schema version
  not known. Both are counted and show nothing.
- OP-02 puts "replayed" and "out of order" together. A record more than 64 behind is refused
  though it was never seen; whether 64 is the right distance depends on the link and is not
  measured.
- The contract has no acknowledgement, so a lost boot report is lost. The table takes a new
  boot from any record and shows the restart with no reason until a boot report comes.
- How a later minor version adds a field is not decided. Here, reserved bytes are checked
  only in the version known in full, and a fixed-size body may be longer in a later one.
