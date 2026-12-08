<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0080 — HookProbe Storage: the protocol server and the storage engine run as isolated services

**Status:** **Accepted (operator, 2026-12-08)** as part of the HookProbe Storage architecture baseline v0.1.0. Not implemented. The operator's draft numbered this record ADR-0076; that number was taken, so it is 0080 here. The kernel interfaces are requirements for review, not decisions.

## Context

The one comparable in-kernel file server has had repeated flaws reachable before authentication, through 2026. A
network-facing parser in the kernel turns any such flaw into control of the device. heqk already runs its TLS
server, its Wi-Fi authenticator and its model harness as isolated EL0 servers in their own address spaces,
admitted as signed workloads (ADR 0065, 0074).

## Decision

- The HSP server and the HPSF engine run outside the kernel, as isolated services.
- The kernel provides narrowly scoped capabilities and nothing else: datagram transport, block I/O on named
  volumes, bounded buffer exchange, device discovery, time and entropy.
- **The network-facing service never has unrestricted access to a block device.** It reaches storage only through
  the engine's interface; the engine reaches blocks only through the kernel's capability-checked block interface.
- The kernel validates device ownership, buffer ownership, block ranges, permissions, completion, time-outs,
  cancellation and device removal. A service cannot cause arbitrary DMA.
- Key custody is unchanged: device identity keys and root secrets do not move into ordinary isolated services.
- Logical services: `hspd` (protocol), `storage-core` (engine), `storage-poold` (devices and replication), with
  key operations, synchronisation and recovery as further roles. They are boundaries of responsibility, not a
  promise of seven processes: the first implementation uses the fewest isolated units heqk supports and splits
  them as the runtime matures.

## Consequences

- heqk today gives an isolated server neither sockets nor blocks (repository survey, 2026-12-08). The interfaces
  are specified as requirements in `docs/storage/kernel-interface-requirements.md` and submitted to the kernel's
  owners; how they are built (rings, pages, synchronous or not) is theirs to decide.
- An isolated server's command is one bounded excursion today (20 ms on the CM5). Bulk transfer and a QUIC event
  loop must fit that model or the model must grow; this is the first question put to the kernel's owners.
