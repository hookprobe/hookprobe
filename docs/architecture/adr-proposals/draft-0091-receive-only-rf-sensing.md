<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0091 (draft) — Receive-only RF sensing, network-attached first

**Status:** 🟡 **Draft for the operator (2026-12-24).** Two clauses record choices the owner made in conversation on
2026-12-24; they are not in force until the operator merges an ADR carrying them.
**Deciders:** operator; os-architect; security; counsel for D1 and D6.
**Relates to:** ADR 0042 (retired: the CM5 radio cannot monitor), ADR 0064 (hardware program), ADR 0073 (ARI),
ADR 0084 D5, ADR 0089.

## Context

Neither existing board has programmable logic; the CM5 has no free PCIe lane; the HookProbe board has one
expansion slot, already promised to an AI accelerator; heqk has no USB host stack. Background:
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

### D3 · The first wideband receiver is a separate Ethernet-attached unit **[owner's choice 2026-12-24]**
Not an M.2 card. heqk gains an EL0 ingest service and no bus or DMA driver.

### D4 · The unit's processor runs bare-metal Rust firmware first **[owner's choice 2026-12-24]**
An exception to "heqk everywhere", limited to the sensor unit. The unit is untrusted until enrolled; heqk verifies
every record and takes no policy, code or configuration from it. The firmware shares `htp-noise` with heqk.

### D5 · The unit emits observations only **[vision]**
Detections, hypotheses and assessments are made in heqk. The FPGA does fixed-rate work; policy, identity,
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
- The HookProbe board's slot J2 stays free for its stated purpose.

## Open items (for the operator)
1. Ratify D3 and D4.
2. Does a transceiver chip with its transmit side unconnected satisfy D1? (Counsel.)
3. Which key signs unit firmware and bitstreams?
4. May an RF *Observed* fact ever alert? (See the amendment draft.)
