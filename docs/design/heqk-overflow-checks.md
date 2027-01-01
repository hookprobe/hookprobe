<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Overflow checks in the product kernel

A release build of Rust lets an integer that grows too large start again at zero. A wrong length or index can follow from
that. The kernel now stops instead, and the device restarts.

**Which code.** Every crate of ours in the kernel, and the IPv4/IPv6 packet code it uses (`smoltcp`, `heapless`, `managed`).
They are named one by one in `os/kernel/Cargo.toml`, because HBoot is built from the same workspace and its bytes are pinned.
Not included: `boot-abi` (shared with HBoot), the cryptographic crates, and the Rust core library.
`tools/ci/overflow_checks.py` (gate g1) fails when a crate of ours is missing from the list. The programs outside the kernel
(`el0-*`) have had the checks for longer; `el0-neuro` and `el0-graph` have them since 2027-01-01 (ADR 0089 A6.3c).
What those two cost, measured on the build Mac (the fastest of 12 alternating runs, optimised for size as on the device;
**not a CM5 figure**): an event in `el0-neuro` 8.7 to 13.1 ns, the end of an hour 226 to 238 ns; in the evidence graph no
difference that could be measured (175 and 172 ns an operation, 71 µs a walk in both).

**What it costs.** Measured on a CM5 on 2027-01-01, one hour of mixed traffic each, the same version without and with checks.
This first measurement had them in every crate of the kernel, so it is the upper end.

| | without | with |
|---|---|---|
| TCP up / down | 109.8 / 105.6 Mbit/s | 109.3 / 105.4 Mbit/s |
| UDP loss | 0.58 % | 0.55 % |
| highest temperature | 50.1 °C | 49.6 °C |
| longest pass of the access point loop | 811 ms | 803 ms |
| kernel payload | 3,040,368 B | 3,105,904 B |

No overflow happened in that hour.
