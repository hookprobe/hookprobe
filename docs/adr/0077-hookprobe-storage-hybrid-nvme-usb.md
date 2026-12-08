<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0077 — HookProbe Storage: hybrid storage, NVMe primary and USB secondary

**Status:** **Accepted (operator, 2026-12-08)** as part of the HookProbe Storage architecture baseline v0.1.0. Not implemented. The operator's draft numbered this record ADR-0073; that number was taken, so it is 0077 here.

## Context

One disk is one copy. The research found consumer SSDs fail at about one percent a year and that their own health
data predicts failure poorly; it also found drives that lose data they had acknowledged. The operator chose a
second, independent device on the same node over RAID.

## Decision

| Property | NVMe | USB |
|---|---|---|
| Role | Primary, authoritative | Secondary |
| Metadata | Authoritative | Replica |
| Write path | Every commit | Replication only |
| Recovery source | Yes | The last verified replica |
| Removal | Not while in operation | Supported, with safe detach |
| On failure | The node enters a degraded or recovery state | The primary continues |

- **The primary commits first; replication to the secondary is asynchronous.** HSP reports, per object and per
  volume, whether a commit is on the primary only or also verified on the secondary. A client may ask for a
  commit that returns only after the secondary holds it.
- An absent secondary is reported as absent. It never appears healthy.
- On reconnection the secondary is verified and brought up to date before it counts as a replica again.
- **The secondary is its own HPSF volume with its own identity**, never a block range of the primary: the two
  devices fail independently. This is not RAID 0, RAID 1 or a concatenation.
- A component named the storage pool manager discovers devices, gives them stable identifiers, tracks capacity and
  health (the NVMe health log; what USB bridges expose), drives replication and performs safe detach.
- USB-attached storage is direct-attached storage of this node. A second node is reached over the network, in a
  later milestone.

## Consequences

- Two new kernel drivers are needed on the first board and neither exists: a PCIe root complex with a writable
  NVMe path, and a USB host stack with mass storage. Both are requirements on the kernel's owners.
- On the CM5 the single PCIe lane is shared by whatever is on it; an NVMe drive and a faster network controller
  cannot both have it.
- Each drive model is qualified by a power-cut test before the product names it (0082).
