<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# hop-detector

Receive-only detector for a frequency-hopping emitter of unknown protocol — Layer 3 for
links whose protocol is closed. See the workspace [README](../README.md) for scope,
verification status and boundaries.

Input: a time-ordered list of bursts (arrival time, centre frequency). Output: a `Hopper`
with the band it occupies, how many frequencies it used, its packet interval and, when the
frequencies sit on a regular grid, the grid spacing. `classify` tries the ExpressLRS
detector first and reports an unknown hopper only for what that does not explain.

A result means "something here is hopping in frequency on a steady clock" and nothing more:
not which product, not an aircraft, not a person. Its confidence ceiling is 40 of 100.

On twelve published recordings of drones, each alone on air in a chamber, the rule behind
`burst-sorter` fired for 7, missed 2 of one model whose gaps wander by more than the limit, and
was silent for 3 that do not hop on a steady clock. For one of the 7 the interval came out twice
the true one ([`capture-replay`](../capture-replay) has the table). No rate is claimed.

**Declared false positives:** Bluetooth (classic and LE connections) and every other
legitimate hopper in the band. The interval and grid spacing are reported so a rule can
tell them apart; this crate does not.
