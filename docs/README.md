# docs/

| Folder | Read it for |
|---|---|
| [`architecture/`](architecture/) | What HookProbe OS is. **Canon for the current product:** [`MissionControl.md`](architecture/MissionControl.md) (target UI), [`MIGRATION-heqk.md`](architecture/MIGRATION-heqk.md) (the move from Linux to heqk) and ADR [0047](adr/0047-heqk-everywhere-on-device-mission-control.md). |
| [`hardware/`](hardware/) | **Proposals (2026-12-24, not decided):** [`HARDWARE_CAPABILITY_ASSESSMENT.md`](hardware/HARDWARE_CAPABILITY_ASSESSMENT.md) (what the CM5 and the HookProbe board can do, by proof level), [`RF_RECEIVER_FPGA_EXPANSION.md`](hardware/RF_RECEIVER_FPGA_EXPANSION.md) (receive-only RF sensing), [`RF_FREQUENCY_COVERAGE.md`](hardware/RF_FREQUENCY_COVERAGE.md) (**the frequency reference:** every band listed, what code handles it, which receiver reaches it), [`RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`](hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md) (the Ethernet sensor unit's firmware), [`HARDWARE_MODELS_BUSINESS_AND_MILITARY.md`](hardware/HARDWARE_MODELS_BUSINESS_AND_MILITARY.md) (two hardware models, one software). The board design itself lives in [`hardware/hookprobe-sbc/`](../hardware/hookprobe-sbc/) |
| [`getting-started/`](getting-started/) | Build, test in QEMU, flash a CM5 |
| [`security/`](security/) | Security model, supply chain, disclosure |
| [`roadmap/`](roadmap/) | [`BuildPlan.md`](roadmap/BuildPlan.md) (phase history; Linux-tier tracks are historical); proposals: [`HOOKPROBE_2027_2028_HARDWARE_ROADMAP.md`](roadmap/HOOKPROBE_2027_2028_HARDWARE_ROADMAP.md), [`SPECTRUM_AWARE_BACKLOG.md`](roadmap/SPECTRUM_AWARE_BACKLOG.md) |
| [`adr/`](adr/) | Architecture Decision Records, numbered, never renumbered. Start with 0047 (heqk everywhere). Index: [`adr/README.md`](adr/README.md). |
| [`design/`](design/) | Dated design notes, audits, bench runbooks. **Status source of truth:** [`heqk-parity-gaps.md`](design/heqk-parity-gaps.md) (gap register) + [`heqk-decisions-2026-11-08.md`](design/heqk-decisions-2026-11-08.md) (decision register) |
| [`research/`](research/) | Investigations, V1→V2 maps, competitive analysis |

The kernel's own deep-dive docs live next to the code in [`os/kernel/`](../os/kernel/)
(start with `ARCHITECTURE.md`). Paths changed in the repo merge: see [`PATHS.md`](PATHS.md).
