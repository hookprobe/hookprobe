# Architecture

Read in this order:

1. [ADR 0047](../adr/0047-heqk-everywhere-on-device-mission-control.md): the product (heqk on every platform, Mission Control served by the device)
2. [`MissionControl.md`](MissionControl.md): the target dashboard / UX spec (canon)
3. [`MIGRATION-heqk.md`](MIGRATION-heqk.md): how and why Linux is replaced by heqk (ADR 0043/0044/0047)
4. [`os/kernel/ARCHITECTURE.md`](../../os/kernel/ARCHITECTURE.md): the kernel itself

Topic docs: [`Architecture.md`](Architecture.md) (connections spine) ·
[`network-fabric.md`](network-fabric.md) · [`network-segmentation.md`](network-segmentation.md) ·
[`runtime-engine-map.md`](runtime-engine-map.md) · [`driver-strategy.md`](driver-strategy.md) ·
[`OS-platform-report.md`](OS-platform-report.md) · HTP: [`htp-v2-handshake.md`](htp-v2-handshake.md),
[`htp-v2-formal-analysis.md`](htp-v2-formal-analysis.md)

**Proposals for review (2026-12-24, not decided):**
[`HOOKPROBE_FULL_STACK_VS_HEQK_ONLY.md`](HOOKPROBE_FULL_STACK_VS_HEQK_ONLY.md) ·
[`PROFILE_CAPABILITY_MATRIX.md`](PROFILE_CAPABILITY_MATRIX.md) (`heqk-only` and `hookprobe-full`) ·
[`RF_EVIDENCE_AND_ALERT_SCHEMA.md`](RF_EVIDENCE_AND_ALERT_SCHEMA.md) ·
[`HEQK_UNIFIED_SERVICE_PLANES.md`](HEQK_UNIFIED_SERVICE_PLANES.md) ·
[`DISTRIBUTED_RF_NETWORK_INTELLIGENCE.md`](DISTRIBUTED_RF_NETWORK_INTELLIGENCE.md) ·
ADR drafts awaiting the operator, with the decisions of 2026-12-24 and the ADRs they touch:
[`adr-proposals/`](adr-proposals/)
