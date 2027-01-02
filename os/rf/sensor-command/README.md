<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# sensor-command

The commands a node may send a sensor unit, as bytes. See the workspace
[README](../README.md).

The telemetry contract
([`RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`](../../../docs/hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md),
section 5, version 0) lists six commands and says what they may be: "Commands are bounded
values or indexes. There is no command that writes memory, sets an arbitrary register or
supplies logic." It fixes no bytes. **The layout here is a proposal**, as the record layout
in `sensor-ingest` is. No unit exists.

| Command | What it carries |
|---|---|
| Select a band plan | An index into a table inside the signed image |
| Select a gain mode | A mode number |
| Request self-test | Nothing |
| Offer an update image | A version counter, a length and a measurement |
| Restart | Nothing |
| Time synchronisation | The node's time with its bound and source (a date, or for a node without one its own monotonic clock), and the number of the unit's record it answers |

## What is here

- `decode`, the unit's reader. One command is one datagram of 24 to 64 bytes. Every length
  is checked before it is used; a reserved byte that is not zero, a body of another length
  and a byte after the end are refused. A later minor version may use the reserved bytes
  and lengthen a body; an unknown major version is refused.
- `encode`, the node's writer. It answers nothing for a command the reader would not read
  back as it is.
- `Issuer`, the node's numbering for one sensor: from zero within each boot of the unit, so
  that the unit can refuse a command it has taken before and one meant for a boot that is
  over. It also keeps the band plan and gain mode last asked for, to compare with what the
  unit's health records state (condition OP-13, "sensor configuration differs from the
  commanded one"). Nothing here raises that condition: the node's table of sensors is in
  `sensor-ingest`, which this does not change.

The layout is in the crate's documentation (`src/lib.rs`).

## How the node learns what a command did

There is no acknowledgement, and none is added. Each command shows in a record the unit
already sends: a band plan and gain mode in the health record, a restart in the next boot
report with its reason, an update in the update status, a self-test in the health
conditions, and the time in the time fields of every record.

## Limits

- **Whether to obey is not here.** A command that reads well may name a band plan the image
  does not hold or a boot that is over. The unit decides that, in `sensor-unit`.
- **Not the secure channel.** Commands come and go as plain bytes for the channel to seal
  and open.
- **An offer names an image; it does not carry one.** How an image's bytes reach the unit is
  not defined in the contract; [`image-fetch`](../image-fetch/) proposes a way.
- **Nothing on a device calls this.** No service sends a command, and only the
  firmware skeleton reads one, in emulation (`tools/build/htp-probe/unit-firmware`).

Seven unit tests here. The unit's side is tested in `sensor-unit`, and the reader is a fuzz
target (`rf-fuzz`, `sensor_command`).
