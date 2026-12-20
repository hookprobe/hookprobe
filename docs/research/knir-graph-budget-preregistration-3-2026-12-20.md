<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Graph budget, third pre-registration: the node tables, and the answer memory that exists (2026-12-20)

**Written and committed before the run. Nothing below has been measured yet.**

The second run ([`knir-graph-budget-results-2-2026-12-17.md`](knir-graph-budget-results-2-2026-12-17.md))
left one bound broken: a scanning device pushes the node count past the cap, and no single edge quota
both holds the heaviest real device and stops that. This run keeps the edge table as it was and tests the
node side.

It also takes in the kernel facts HomePods posted on
[hookprobe/hookprobe#2629](https://github.com/hookprobe/hookprobe/pull/2629) on 2026-12-17. I read them
only after the second run, so that run did not use them. Two matter here:

- The 24-hour answer memory is not hypothetical. It is `peerkey::NameTable`
  (`os/neuro/neuro-core/src/peerkey.rs`): keyed by **(device, address)**, **4 ways**, the oldest entry in
  a full set is evicted, **4,096 entries** (`os/neuro/neuro-dp/src/lib.rs`, 128 KiB). The second run
  modelled it as unbounded and keyed by address alone. This run models it as it is.
- The port cap is a storage rule and must work for UDP by itself, because the kernel has no UDP port-scan
  detector. It already does (the cap is per protocol); nothing changes.

## What this run can and cannot show

Same 20-day recording, same device list. It is a **development set**, now looked at twice. A pass means
"this is the design to write into an ADR 0089 amendment and to test on the primary recording". The
primary recording stays unopened.

## Fixed from the second run (not swept again)

Edge table of 40,960 entries, two candidate sets of 8, at most 4 ports per (device, address, protocol)
then one "many ports" edge, an edge quota of 4,096 per device, 7-day expiry.

## New rules under test

1. **Node quota.** A device may create at most **3,072 addresses** and **1,024 names**. A node is charged
   to the device whose edge created it, until the node's last edge is gone. An edge to a node that is
   already there costs nothing. A refused node means the edge is not stored; it is counted.
2. **Hard caps.** A new node is refused when devices + addresses + names reach the node cap, or names
   reach the name cap. So the caps cannot be passed; the question becomes what is lost to keep them.
3. **High water (an arm).** Above 7/8 of a cap, a device that already holds **512 addresses** (or
   **128 names**) gets no new node of that kind. Devices under that floor are still served.
4. **Answer memory as it exists.** (device, address) → name for 24 hours, in a bounded table. The
   `answered` edge is written when that device connects to that address and the memory still has the
   answer. The new name it may bring is charged to the connecting device.

The reference applies the port cap and the answer rule with an **unbounded** memory, and none of the
quotas or caps. Recall is measured against it.

One change of meaning from the second run: an answer now counts only for the device it was sent to. The
reference's edge counts will differ slightly from the second run's for that reason.

## Arms (12)

| Dimension | Values |
|---|---|
| Node cap / name cap | 8,192 / 2,048 · 16,384 / 2,048 · 16,384 / 4,096 |
| High water | off · on |
| Answer memory | 4,096 entries, 4 ways (today's) · 8,192 entries, 8 ways |

Bytes, at 16 per edge and node entry and 64 per name: 896 KiB, 1,024 KiB and 1,152 KiB for the three cap
pairs. The answer memory is extra and already exists: 128 KiB today, 256 KiB for the larger one.

## Variants

Each at 30 devices (as recorded) and 90 (each device three times). Attackers start at 12:00 on day 16.

| Variant | Injected | Judged |
|---|---|---|
| recorded | nothing | yes |
| scans1 | one device: 200,000 addresses on TCP 23 in an hour, then 65,535 ports of one address | yes |
| names1 | one device: queries for 50,000 new names in an hour | yes |
| both3 | three devices, each: 200,000 addresses in an hour, then 50,000 new names | yes |
| both8 | eight devices, the same | reported only |

Attackers' own edges are in no recall figure.

## Pass rule

An arm **passes** when, at 30 and at 90 devices, in **every judged variant**, the lowest value over the
six query days meets all of: 7-day recall ≥ 0.999, worst single device ≥ 0.99, two-hop walk recall ≥ 0.999.
The caps hold by construction and are not a separate criterion.

## What I expect, said before the run

- 8,192 / 2,048 without high water should pass scans1 narrowly if normal traffic stays near 4,900 nodes,
  and fail both3 on the cap.
- 90 devices put three times the answers into a 4,096-entry memory. I expect it to lose answers early and
  the walk recall to fall. If so, that is a finding about a table that ships today, not only about D5.
- both8 cannot pass for the heaviest device in any arm: eight devices at quota want more than any cap
  here. What matters there is that devices under the floor lose nothing.

## How the result will be read

- **The cheapest passing arm is the proposal** for an ADR 0089 D5 amendment (to be written, not accepted,
  by me). If it needs more than 1 MiB, that goes to the operator and HomePods as a budget question.
- **If only arms with the larger answer memory pass,** the name table's size is raised as a separate
  request against `os/neuro`, with this run as the evidence.
- **If nothing passes,** the result says which loss counter caused it. No constant here is moved after
  the run.

Also reported without a threshold: every refusal counter split into attackers and others, devices below
0.99, entries and nodes used at most, answers lost early from each memory.

## Not covered

- Spoofed source addresses (many fake devices). The quotas are per device as the graph sees it.
- Whether 16 bytes hold a node entry with a creator and a reference count, and the cost per packet. Both
  are for the kernel side to measure once a Rust table exists.
- An attacker that floods the answer memory. Its sets are shared by all devices, so a device that
  receives many answers can push out other devices' entries. The injected devices here receive no answers,
  so this is not measured.
