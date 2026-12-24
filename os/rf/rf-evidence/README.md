<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rf-evidence

The interconnect: maps Remote ID, DJI DroneID and ExpressLRS outputs into one
`RfEvidence` record (source, stage, confidence, provenance, positions, claimed
identifiers, emitter summary). See the workspace [README](../README.md).

- `from_remote_id_payload` — one Remote ID transport payload → one Observation merging
  every message it carried.
- `from_dji_droneid` — one DJI frame → one Observation; an implausible frame yields none.
- `from_elrs_detection` — one detector result → one Detection.

`integrity_verified` is `false` for every source today. `raises_threat_alert_alone()` and
`establishes_identity()` always return `false`.
