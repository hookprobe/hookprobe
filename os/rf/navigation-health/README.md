<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# navigation-health

How well a navigation module receives, from what the module itself reports. See the
workspace [README](../README.md) for scope, verification status and boundaries.

```
cargo test -p navigation-health                # 23 tests
```

`no_std`, no heap, no floating point. It is backlog item U-5 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md). **No module
has been connected**, no heqk driver reads a serial line into it, and the kernel does not
call it.

## What it reads

The serial line of a u-blox M8 or F10 module. The first one it is meant for is a SAM-M8Q on a
Matek M8Q-5883 board. The layouts are those of u-blox's "u-blox 8 / u-blox M8 Receiver
description" (UBX-13003221, R28) and "u-blox F10 SPG 6.00 Interface
description" (UBX-23002975, R02).

| Message | What is taken from it |
|---|---|
| UBX-MON-HW (M8) | The gain control's figure, the noise figure, the antenna's state, the module's own flag for a disturbed reception |
| UBX-MON-RF (F10) | The same, from the block of the band at 1575.42 MHz. The other band is not read |
| UBX-NAV-SAT | Of each satellite: its system, its carrier to noise and its quality |
| UBX-NAV-STATUS | Whether there is a fix, and the module's own flag for doubtful signals |

`ubx::Reader` finds frames in bytes that come in pieces of any length, between text
sentences and broken frames. `ubx::read` refuses a message whose length, version or gain
does not fit.

**No position is read.** The message that has one is not among these. Which satellite
it is, and where in the sky, is not read either: with the time, that says where the module
is.

## What it says

`Health` follows the reports, on the caller's clock and not on the module's, and says a
fact once it has held for longer than a set time.

| Gain | Carrier to noise | It says | Condition |
|---|---|---|---|
| fell | fell, or too few satellites are left | `BothFell` | OP-12, "reception degraded in band X" |
| fell | rose | `GainFellCarrierRose` | none: the closed list has none for it |
| any other pair out of its range, as under a roof | | `Other` | none |
| in its range | in its range | `Usual` | none |

It also says when a fix that was there is gone, and when the antenna is shorted or open
(OP-11). A fix that never was is not lost.

The carrier is the mean of the strongest few GPS and Galileo satellites, a number the
caller sets. GLONASS is left out, since it sends beside 1575.42 MHz.

## Recording a module

The ranges have to come from the module itself. A tool for the bench records one on a serial
line of a computer, with the board fed as its maker says and its serial pins at a level both
sides take:

```
cargo run --release -p navigation-health --example record -- <device> <new file> --minutes 60
cargo run --release -p navigation-health --example record -- --sum <file>
cargo run --release -p navigation-health --example record -- --try <file> --gain 3000-5000 --carrier 35-45
```

An F10 is recorded with `--module f10`. `--try` runs the rule over a recording and prints what
it would have said with those limits; the two ranges in the line above are made up.

It switches the three messages on and the text sentences off, and at the end back to what the
module sends when it starts. Nothing is saved in the module: taking its power away undoes it
too. **No position is written, and nothing one can be worked out from**: of a satellite only
its system, carrier and quality are kept, and times count from the start of the recording.
The sum gives the lowest, middle and highest of each figure, and 1 and 99 in 100.

It was tried on a stand-in over a pseudo-terminal, not on a module. A recording is not for
the repository: when and how well a module at one place receives is its owner's to share.

## Limits

- **No range and no time has a default.** A module has to be watched where it will stand,
  in ordinary days, before they can be set. Nothing has been measured.
- OP-12 is worded by a noise floor outside its calibrated range. A gain that fell with the
  carrier is this module's sign of that, not a measurement of the floor.
- A figure that goes in and out of its range begins a new stretch each time, and nothing is
  said until one is long enough.
- The module's two flags are handed on and nothing here rests on them. The manual says the
  one for doubtful signals speaks of its own moment only.
- The gain figure may be of more than one system's signals. Whether GLONASS has to be
  switched off in the module for a steady figure is to be found out on the module.
- At 9600 baud, the module's speed at first, a line carries 960 bytes a second. The three
  messages with 20 satellites are 348. The text sentences it sends by itself share the line,
  and with many satellites both may not fit.
- The messages have to be switched on in the module; `ubx::set_rate` makes the requests for
  an M8 and `ubx::set_rate_by_key` for an F10. The recorder below sends them; on heqk nothing does yet.
- What looks like the beginning of a long frame holds back what follows, by 3,068 bytes at
  most.
- **The M8 and the F10 only.** Of an F10 the band at 1176.45 MHz is left out: its gain is
  reported, but the satellite message carries only the first band's carrier to noise for GPS
  and Galileo.
- An F10 whose firmware reports disturbances in a message of its own (UBX-SEC-SIG) leaves
  the flag in UBX-MON-RF at "unknown", as its manual says. That other message is not read.
- An antenna built into the module, as the SAM-M8Q's is, may never be shown shorted or open.
