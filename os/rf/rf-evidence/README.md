<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rf-evidence

The interconnect: maps Remote ID, DJI DroneID and ExpressLRS outputs into one
`RfEvidence` record (source, stage, confidence, provenance, positions, claimed
identifiers, emitter summary). See the workspace [README](../README.md).

- `from_remote_id_payload` — one Remote ID transport payload → one Observation merging
  every message it carried. Where it carries two values of one kind, the first is kept, and
  `from_remote_id_payload_counted` says how many other values there were of each kind
  (`Unreported`). That is a count and no finding: nothing here says a sender may not
  carry two, and the same value twice is not counted.
- `update_from_remote_id_payload` — a further payload from the same transmitter, read the
  same way: its values replace the ones held, and the same payload a second time moves
  the provenance and nothing else.
- `from_dji_droneid` — one DJI frame → one Observation; an implausible frame yields none, and
  neither does one with no printable serial number and no position.
- `from_elrs_detection` — one detector result → one Detection.
- `from_hopper`, `from_classification` — a frequency hopper of unknown protocol → one
  Detection.
- `from_steady` — an emitter that stays on air on one frequency → one Detection that names
  no protocol.
- `from_periodic` — an emitter that switches on and off at a fixed period → one Detection
  that carries the period and names no protocol.

`integrity_verified` is `false` for every source today. `raises_threat_alert_alone()` and
`establishes_identity()` always return `false`.
