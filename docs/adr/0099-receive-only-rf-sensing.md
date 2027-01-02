<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0099 — Receive-only RF sensing, network-attached first

**Status:** ✅ **Accepted by the operator 2027-01-02**, in force from the merge of this file. Until then it was the draft
`rf-sensing` (revised 2026-12-24 after the operator's decisions DEC-03 and DEC-04; D4a added 2026-12-27 on the operator's
decision of that day). The decision text is the draft's, unchanged. Acceptance settles none of the open items at the end,
and counsel's view on D1 and D6 is still to come.
**Deciders:** operator; os-architect; security; counsel for D1 and D6.
**Relates to:** ADR 0042 (retired: the CM5 radio cannot monitor), ADR 0064 (hardware program), ADR 0073 (ARI),
ADR 0084 D5, ADR 0089.

## Context

Neither existing board has programmable logic; the CM5 has no free PCIe lane; the HookProbe board has one
expansion slot, whose primary purpose is local AI acceleration (DEC-03); heqk has no USB host stack. Background:
`docs/hardware/HARDWARE_CAPABILITY_ASSESSMENT.md`, `docs/hardware/RF_RECEIVER_FPGA_EXPANSION.md`.

## Decision

### D1 · The sensing subsystem is receive-only **[vision]**
No transmit chain, amplifier or transmit-capable connector in the sensing path; no bitstream that can create an
emission. No jamming, no interception of content, no cellular subscriber or equipment identities, no profiling of
persons. Product statements scope "receive-only" to the sensing subsystem, because the appliance contains licensed
transmitters.

### D2 · Use the radios that exist first **[vision]**
Bluetooth advertising and Wi-Fi scan results on the CM5 (R0); the 802.15.4 / Bluetooth LE radio in the HookProbe
board design (R1).

### D3 · RF acquisition has its own path; the first wideband receiver is an Ethernet-attached unit **[operator's decision 2026-12-24]**
The M.2 slot's primary purpose is local AI acceleration, and RF sensing never depends on it. The receiver and
FPGA path is validated independently. heqk gains an EL0 ingest service and no bus or DMA driver. Sensor and
accelerator both integrate through heqk service interfaces and the one evidence graph.

### D4 · The unit may run small, signed, fixed-function bare-metal firmware **[operator's decision 2026-12-24]**
An exception to ADR 0047 D1, limited to the sensor unit and to eight functions: acquisition, filtering,
timestamping, bounded buffering, metadata extraction, authenticated telemetry, watchdog supervision and secure
firmware update. It is not a second operating system, a policy authority, an application runtime or an
attribution engine, and it is not a compute worker in the sense of ADR 0071. heqk stays the coordination layer;
HookProbe services keep detection, correlation, policy and alert authority. The exception holds only with a
documented threat model, memory and DMA constraints, update-signature requirements, a telemetry contract,
recovery behaviour and physical hardware validation:
[`../hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`](../hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md).
The last of these does not exist yet.

### D4a · heqk itself is to be tried on the unit's processor **[operator's decision 2026-12-27]**
D4 permits bare-metal firmware; it does not require it. The operator decided on 2026-12-27 that running heqk
natively on the unit's own application processor is not in conflict with D4 and is to be tried, on a receiver
board that has processor cores beside its programmable logic, in the same effort as the kernel's port to a
second Arm processor family. If the trial succeeds the unit is one more heqk platform and not a second firmware
base, and ADR 0047 D1 needs no exception for it.

What the trial does not change: D1 (receive-only), D3 (an Ethernet unit; the appliance's heqk gains an EL0
ingest service and no bus or DMA driver), D5 (the unit emits observations only), D6 and D7. The telemetry and
command layouts, the admission rules and the update rules of `os/rf` are the same whichever software the unit
runs.

What the trial has to settle, stated as facts and not decided here:

- **Architecture.** heqk has two architecture crates, 64-bit Arm and x86-64. The low-cost boards of this kind
  carry two 32-bit Arm cores, which would be a third architecture in `os/kernel`: boot, exception entry, the
  memory-management unit and the interrupt controller. The larger family of the same maker carries 64-bit Arm
  cores, which the existing architecture crate targets. Which board is tried is the operator's choice.
- **A driver on the unit.** On the unit, the samples reach the processor from the programmable logic by a
  bus and a memory-transfer device. D3's "no bus or DMA driver" is about the appliance. Under heqk on the unit
  that device needs a driver and a capability, and it is the part of the unit that touches sender-controlled
  input first.
- **The limits of D4.** Whether the eight functions and "not a policy authority, not an application runtime"
  bind a unit that runs heqk as they bind bare-metal firmware. This ADR assumes they do until the operator
  says otherwise: a unit is still a sensor, whatever it runs.
- **Boot trust.** The board's boot ROM and first-stage loader, the loading of the bitstream, and how heqk's
  signed boot chain meets them. No fuse is programmed and no key is chosen in a trial.
- **What exists.** Every `os/rf` crate a unit would carry (`sensor-unit`, `sensor-command`, `sensor-update`,
  `iq-spectrum`, `burst-extract`, `steady-detector` and what they depend on) builds for the bare 32-bit Arm
  target `armv7a-none-eabi`. That is a build check on a development machine and nothing more. No part of the
  kernel has been built for that target.

Until the trial reports, bare-metal firmware under D4 stays the other path, and backlog items B-2 and B-3 are
written so that their results hold for either.

### D5 · The unit emits observations only **[vision]**
Detections, hypotheses, assessments and alerts are made on the heqk node, under the rules of the amendment draft `rf-vocabulary`. The FPGA does fixed-rate work; policy, identity,
correlation and signing authority stay in software.

### D6 · Raw samples and identifying fields are off by default **[vision]**
Raw capture is bounded, access-controlled and journaled. Remote ID identifying fields are stored as keyed hashes
unless the site operator has a documented legal basis.

### D7 · No selection without measurement **[vision]**
Receiver and FPGA are chosen from conducted bench results, and no RF performance figure is published before it is
measured on hardware (extends ADR 0064 D7).

## Consequences
- A second firmware base with its own secure boot, SBOM and CRA entry.
- An Ethernet port or a switch is consumed per sensor; the boards cannot source PoE.
- The HookProbe board's slot J2 stays free for an AI accelerator. No software uses one today.

## Open items (for the operator)
1. A dated note under ADR 0047 D1 pointing to D4, and one sentence in ADR 0064 for D3. Neither is made with this ADR.
   Proposed for 0047: "The sensor unit of ADR 0099 is an exception: it may run small, signed, fixed-function bare-metal
   firmware (0099 D4), and heqk is to be tried on it (0099 D4a)." Proposed for 0064: "RF acquisition does not use slot J2;
   its first wideband receiver is an Ethernet-attached unit (ADR 0099 D3)."
2. Does a transceiver chip with its transmit side unconnected satisfy D1? (Counsel.)
3. Which key signs unit firmware and bitstreams?
4. Which processor runs the firmware, and whether it can verify SLH-DSA signatures in acceptable time. (Measured
   2027-01-02 on an emulated Cortex-A9 only: `docs/hardware/RF_RECEIVER_FPGA_EXPANSION.md` section 5.1.)
5. For D4a: which board is tried (32-bit or 64-bit cores); who writes the architecture work in `os/kernel`;
   whether D4's limits bind a unit that runs heqk; and what result ends the trial either way.
