<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# radio-environment

Counts what a Bluetooth scan and a Wi-Fi scan see, by kind and never by sender, and says
when that changes. See the workspace [README](../README.md) for scope, verification status
and boundaries.

Backlog item R0-4 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md): "radio-environment
change records (counts by type, no addresses)", with "record emitted on change beyond a set
threshold; no hardware address stored". This crate is that item at its first validation
level (host tests) and no further. It needs no new radio: both scans already run on the CM5.

```text
Bluetooth advertising reports ─┐                     ┌─► census: addresses seen, per class, per pass
                               ├─► class + one of ───┤
Wi-Fi scan results ────────────┘    512 places       └─► change: appeared / vanished / count moved,
     (address read once, then dropped)                   once it has held for several passes
```

Two more watches share the crate's keyed hash. `own_name` says when our network name is seen
on an address outside our own set (backlog U-6). `own_clients` says when our own Wi-Fi
clients keep leaving and coming back far more often than they usually do (row H-2 of
[`PERIMETER_USE_CASE_MATRIX.md`](../../../docs/roadmap/PERIMETER_USE_CASE_MATRIX.md)). It
names no cause, counts nothing the node did itself, and is silent until it has learned what
is usual. One that starts again beside an access point already running can be told who is
connected (`already_here`) and what the last one had learned (`learned`, `resumed`), which is
the number of returns in each of its last windows and nothing of any client. No driver hands
it a join or a leave yet: the kernel's bench feature `ridtap` feeds it made-up ones.

## Classes

| Class | Told apart by | Addresses |
|---|---|---|
| Bluetooth, public | Address type 0 or 2 | Stay |
| Bluetooth, static | Random address, two top bits `11` | Stay, at least until the device restarts |
| Bluetooth, resolvable private | Random address, two top bits `01` | Change by design |
| Bluetooth, non-resolvable private | Random address, two top bits `00` | Change by design |
| Wi-Fi network, 2.4 GHz / 5 GHz / other | The band field of the scan result's chanspec | Stay |

A class is a kind of address or a band. There is no class for a maker, a device model, a
name or a person, and the count reads neither the advertising data nor the network name.
The one place a network name is read is the `own_name` module below, which compares it
with the node's own names and drops it.

## What is kept

An address is used once, to work out one of 512 places with a keyed hash (SipHash-2-4)
under a key the caller supplies, and is then dropped. The crate holds, per class, a few
sets of marked places: the pass in progress, the last passes, and the state last reported.
Under 3 kB in all, fixed.

- Without the key, a marked place says nothing about an address.
- A marked place fits one address in every 512, so the sets cannot be turned back into a
  list of senders, with or without the key.
- With the key **and** the sets, someone can still test one address they already have: an
  unmarked place shows it was not seen, a marked one that it probably was. The sets are
  personal data for as long as they are held. They stay in memory because comparing passes
  needs them; nothing here writes them out or hands them on.
- The key should come from the hardware generator at start and never be stored, as the
  kernel does for its source keys. Once it is gone the sets say nothing.

What is handed on (`Census`, `Baseline`, `Change`) holds counts by class, times and the
sensor's provenance. Nothing in it is worked out from one address.

## When a change is reported

The caller feeds every report of a scan pass and calls `close`. The last three passes are
kept (`settle_windows`, two to four).

- **Addresses that stay.** A sender has *appeared* once it was seen in every one of those
  passes and *vanished* once it was seen in none. One missed pass, or senders seen once in
  passing, are neither. When appeared and vanished together reach the threshold (five, or
  a quarter of the state last reported if that is more), one `Change` says so and that
  state becomes the reference. Small changes add up until they reach it. As many other
  senders is a change although the count is the same.
- **Addresses that rotate.** Who is there cannot be followed, so only the count is: a
  change when the lowest count of those passes is above the reference by the threshold, or
  the highest below it.
- The first level of each class is a `Baseline`, not a change.
- A pass that did not run to its end is given up with `discard`. Closing it would read as
  everything having vanished.

## What a record means

"The number of addresses of this kind seen here changed." It is an Observation in the
terms of the [evidence schema](../../../docs/architecture/RF_EVIDENCE_AND_ALERT_SCHEMA.md),
kind "environment change": it names no device, no person and no cause, and opens no alert
on its own. Whether anything follows from it is for the kernel's rule path.

## Our own name on an address outside our set (`own_name`)

Backlog item U-6, for row H-1 of the use-case matrix: "our network name on an address
outside our own set", "reported after it holds for several scan passes; no foreign
address stored". This module is that item at its first validation level (host tests).

A node knows the names of the networks it serves and the addresses it serves them from.
`own_name::Watch` takes each network of a Wi-Fi scan (name, address, chanspec) and says
what it is to this node:

| Sighting | |
|---|---|
| Not our name | Compared and dropped. Nothing of it is kept or counted by name |
| Ours | One of our names from one of our addresses |
| Outside | One of our names from an address outside our set |

An outside sighting marks one of 64 places, worked out with the keyed hash from the
name's number and the address; the address is then dropped. "Held" is: one place marked
in three of the last four passes (`Config`, starting values). Then `Change::Outside` is
said once, with the passes, the places held, the places marked in that pass and the
Wi-Fi classes seen. When no place was marked in any of the last four passes,
`Change::NoLonger` is said once. A pass that did not run to its end is given up
(`discard`) and neither counts nor breaks what held.

What it does not mean:

- **Outside our set is all it says.** A range extender the owner added and did not
  enter, a second access point, a neighbour whose network has the same common name:
  each is outside our set. Nothing says who runs the other network or why. It is a
  candidate detection at low confidence, raises nothing by itself and names no one.
- **A network that copies our address as well as our name is taken for ours.** An
  address can be set freely, and no channel, security setting or level is compared.
- **Names are compared byte for byte.** A name that only looks like ours is another
  name. A network that hides its name is not matched.
- **Only a place is kept**, so another outside address on the same place is taken for
  the same one: about one address in 64 (a test finds such a pair and shows the two
  read alike). With a new outside address in every pass and none that stays, 4,000
  made-up passes said "outside" at most a dozen times by that chance.
- The marks are personal data for as long as they are held, as the sets above are:
  with the key and the marks someone can test one address they already have.

`rid_ingest::escan::name_from_bss_info` reads the name out of a scan result at the
offsets heqk's own `cyw43.rs` reads it (length in byte 18, cut at 32; bytes from 19). A
test goes from made-up scan-result bytes to the two changes.

## Limits

- **Addresses, not devices.** A device that changes its address is counted once per
  address, and one transmitter can send under as many addresses as it likes. A count can
  be inflated by anyone in range.
- **Counts are estimates.** Two addresses can share a place: one scene of twenty in three
  has such a pair. A count is the places marked, raised by the number that share one on
  average (the same up to 23, a few more above). Appeared and vanished are not raised, so
  they are low in a crowd. Passers-by that fall on one place in every pass can be taken
  for a sender that stayed. With every place marked the count is a floor (`at_least`).
- A network that changes channel inside its band is not seen as a change, and a network
  that changes band is seen as one gone and one new.
- The thresholds are starting values. No real scan was used to choose them, and nothing
  here knows how often heqk scans or how many senders one pass misses.
- **Called only by the self-test of the kernel's bench feature `ridtap`**, under QEMU, with
  made-up scan passes and a made-up key. The shipping image does not have it. For a live
  count no driver reports the end of a pass yet, today's scans do not repeat over the same
  channels, and the key has to come from the hardware generator.
- Tested on the host with made-up addresses and names only (56 tests, and a fuzz check in
  [`rf-fuzz`](../rf-fuzz/)). Never run on a device or against a real scan.

## Sources

- Address type values and the two top bits of a random address: Zephyr
  `include/zephyr/bluetooth/addr.h` (Apache-2.0, read 2026-12-25). Not checked against the
  Bluetooth Core Specification text.
- The band field of a chanspec: heqk's own `hal::ari`, which reads it on the CM5.
- SipHash-2-4: written here after the kernel's `srckey.rs`, and checked against the 64
  vectors of its authors' reference (`tests/siphash_vectors.rs`).

No code from outside this repository is in the crate.

`no_std`, no heap, no floating point, no `unsafe`.
