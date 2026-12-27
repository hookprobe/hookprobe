<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# burst-sorter

Splits a mixed burst list into groups that each look like one emitter. See the workspace
[README](../README.md) for scope, verification status and boundaries.

A receiver hears every emitter in range at once; the Layer-3 detectors each assume their
input is one emitter. The sorter sits between them. It uses three cues and no protocol
knowledge: bursts far apart in frequency are different emitters; a regular train of bursts
on one frequency is an emitter that does not hop; and inside a band the bursts of one
emitter fall on a regular time lattice. Bursts that fit no lattice — a Wi-Fi network
sending when it has traffic, noise — stay unassigned.

The train on one frequency is taken out first, by timing among the bursts of that
frequency alone. Sorted by timing alone, such a train and a hopper each took whichever
burst came first at a moment both had a packet, and neither group was what it had been: in
the synthetic scene tried (a burst every 2.5 ms on one frequency beside a link of 250
packets a second) twenty bursts changed sides, the link lost its rule and the train was
reported as a hopper. A train is left in when it is one channel of something wider: the
same interval is carried on through the band before the train's first burst or after its
last, or the slots between its bursts are filled while it is on air. It is never part of
something that sends while it does: where at least half of the train's bursts have another
burst of the band beside them in time, on another frequency, there are two emitters. That
tells a train from a hopper it is in step with. `Config::same_freq_hz` (200 kHz) says
how far apart two bursts on one frequency may be; 0 sorts by timing alone, as before.

`sort` returns the groups; `classify_all` sorts and then runs the ExpressLRS and
unknown-hopper detectors on each group.

**Limits.** A stray burst can land on a lattice by chance, so groups are mostly, not
purely, one emitter. Dense irregular traffic (around one burst per millisecond with the
default tolerance) forms lattices of its own. An emitter much quieter than the rest of its
band is not found. Two hoppers with the same interval and phase cannot be separated; nor
can a hopper and a train on one frequency of the hopper's own interval that falls exactly
between its packets, or one in step with a hopper that loses more than half its packets.
A hopper that stays on one channel for more than two thirds of the list is split. The
three thresholds that tell a train from a hopper's channel were chosen by hand. Tested
only on synthetic mixes.
