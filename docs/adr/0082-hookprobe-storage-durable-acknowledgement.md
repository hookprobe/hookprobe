<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0082 — HookProbe Storage: no acknowledgement before durability

**Status:** **Accepted (operator, 2026-12-08)** as part of the HookProbe Storage architecture baseline v0.1.0. Not implemented. The operator's draft numbered this record ADR-0078; that number was taken, so it is 0082 here.

## Context

A device's completion of a write is not proof that the data survives a loss of power: drives hold writes in
volatile caches. The research cites published tests in which most drives misbehaved under power faults, and a
small 2022 test in which two of four consumer NVMe drives lost data they had acknowledged as flushed.

## Decision

- **HSP never reports a durable write as successful before HPSF confirms that its transaction is on qualified
  non-volatile storage.**
- That requires, and the specifications define: the order of writes within a commit; a cache flush (or FUA where
  the device has it) before and after the root is published; verification at mount; and recovery that returns to
  the last acknowledged commit.
- **Hardware is qualified, not trusted.** A drive model and firmware are named by the product only after a
  power-cut loop on that model shows no loss of acknowledged data. A drive that reports flush support and loses
  data is excluded.
- Two gates, kept apart (operator, 2026-12-08):
  1. *Crash consistency of HPSF*, demonstrated by fault injection on a simulated device, before HPSF is considered
     suitable for personal data.
  2. *Physical power-loss qualification* on real drives and the real board, before a release.
- The five principles the operator set as non-negotiable are part of this record: never acknowledge a durable
  write before it is durable; never give a network-facing service unrestricted kernel or disk access; never
  depend on one network interface or one storage device; never invent cryptographic primitives; never trade data
  integrity for transfer speed.

## Consequences

- Throughput targets (100 MB/s on 1 GbE, 250 MB/s on 2.5 GbE) are goals to be measured, and are subordinate to
  this record: a transfer rate that is reached by acknowledging early does not count.
- A power-cut rig is needed for the second gate; it does not exist.
