<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# burst-sorter

Splits a mixed burst list into groups that each look like one emitter. See the workspace
[README](../README.md) for scope, verification status and boundaries.

A receiver hears every emitter in range at once; the Layer-3 detectors each assume their
input is one emitter. The sorter sits between them. It uses two cues and no protocol
knowledge: bursts far apart in frequency are different emitters, and inside a band the
bursts of one emitter fall on a regular time lattice. Bursts that fit no lattice — a Wi-Fi
network sending when it has traffic, noise — stay unassigned.

`sort` returns the groups; `classify_all` sorts and then runs the ExpressLRS and
unknown-hopper detectors on each group.

**Limits.** A stray burst can land on a lattice by chance, so groups are mostly, not
purely, one emitter. Dense irregular traffic (around one burst per millisecond with the
default tolerance) forms lattices of its own. An emitter much quieter than the rest of its
band is not found. Two emitters with the same interval and phase cannot be separated.
Tested only on synthetic mixes.
