<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# sensor-update

Which image a sensor unit starts. See the workspace [README](../README.md).

Backlog item B-3 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) is
"bitstream and firmware signing with recovery image": a tampered image is refused, the
recovery image boots, a rollback is refused. **This crate is the part of that with no
cryptography and no hardware in it**: the decision, given what a verifier found. It checks
no signature and touches no key. B-3 waits on a key decision that has not been made, and
its acceptance is not met by this.

It follows section 4 of
[`RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`](../../../docs/hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md):
two slots; a new image runs on trial and is kept only after it completes a handshake with
its node and passes self-test; a version counter that cannot decrease.

## The rules

At every start (`at_start`), from what is stored and what the verifier found in each slot:

1. A slot on trial is started if the verifier accepted it, its version counter is not
   below the floor, and it has a start left. Each such start uses one up.
2. Otherwise the trial is over, and the kept slot is started on the same two conditions.
3. Otherwise the other slot is, on the same two conditions, unless what it holds was
   offered and has never been kept.
4. Otherwise the recovery image is.

`at_start` is given what the verifier found in both slots. `at_start_asking` takes the same decision and asks about a slot
only when it turns on it, at most once each, because a signature check is slow. A test holds the two to each other over
every small state. Neither says that the image in the other slot is damaged: `at_start` has no report for that, and
`at_start_asking` does not look.

While running: an offer below the floor is refused, and any offer while a trial runs
(`offer`); a new image is only ever written to the slot that is not kept, and before its
first byte is written that slot is marked as holding nothing proven (`receive`, then
`stage`); the mark goes, and the floor rises to an image's version counter, when that
image is kept (`confirm`), not before; a failed self-test ends a trial at once
(`abandon`).

Two consequences, each a test:

- **A trial that fails can go back**, because the floor did not move when the trial began.
- **A signed older image does not come back.** If the kept image is damaged and the other
  slot holds the version before it, the unit starts the recovery image, not the older one.
  That is the price of refusing a rollback, and it is the reason a recovery image is needed.

A third came later, with three tests:

- **An image is started off trial only if it left the factory in its slot or was kept.**
  One whose trial ran out or was given up, or that was written and never staged, is
  started on a trial or not at all. See [below](#an-image-that-was-never-kept-is-not-started-off-trial).

## What the tests show

Fifteen scenes, and one run of 400,000 starts with random offers, damaged slots, signed
older images in place of the one offered, and trials confirmed, failed or left alone. In
that run:

| | |
|---|---|
| Images kept | 40,278 |
| Trials that ran out of starts | 3,924 |
| Older offers refused | 40,009 |
| Starts of the recovery image | 50,373 |

and at every start: nothing was started that the stand-in verifier had not accepted;
nothing below the highest version ever kept; no trial more than its three starts
unconfirmed; the floor never went down; nothing started off trial that was offered and
never kept; and the recovery image only when the kept slot could not run.

## Keeping the state through a power loss (`store`)

The rules ask that what is stored "be written whole or not at all". No store does that
by itself: power can go while a write is under way. `store` keeps the state twice, 24
bytes a copy. Each copy carries the number of its write, at both ends, and a CRC-32. A
write goes only to the copy that does not hold the newest state, so the newest state
stays untouched until its successor is whole. The module holds no storage and does no
input or output: it gives the bytes of a copy (`encode`), says what two copies hold
(`load`), and says which copy to write next and with what (`next`).

- A copy is whole only when it is, byte for byte, what `encode` gives for the number and
  state read from it. A store of all zeros, or erased to all ones, holds nothing.
- Two whole copies whose numbers are not neighbours, or where the newer has the lower
  floor, were not both written by this code. Nothing is taken from either.
- `next` refuses a state with a lower floor than the one the store holds.

**Promised**, if a write changes no byte outside its copy and a copy is written from its
first byte to its last, over a whole copy or over bytes erased to all zeros or all ones: after a write cut at any
byte, `load` gives the state before the write or the state being written, and nothing
else. Tested at every cut point of 3,000 made-up writes in three kinds of store.

**Not promised**: anything against a writer. The checksum is against accidents; whoever
can write the store can write a lower floor with a right checksum, and putting back
both copies as they were before an image was kept brings the old floor back (a test
shows it). For a copy that holds anything else after a cut (a cut over an earlier cut,
an erase that stopped half way, decayed bytes) only the checksum stands in the way, and
random bytes pass it about once in 2³² times.

**One copy lost** takes the state back one write, and the floor with it if that write
kept an image, until the state has been written a second time and both copies hold it.
After that either copy can be lost. A test shows both.

One run of a unit that updates through this store and loses power during one write in
five, at a random byte, over old bytes, erased bytes or made-up ones:

| | |
|---|---|
| Power-ons | 200,000 |
| Writes | 308,739 |
| Writes cut | 61,713 |
| Cut writes that left the new state whole | 18 |
| Power losses before anything was started | 40,079 |
| Images kept | 9,846 |
| Starts of the recovery image | 40,752 |

and at every power-on: the store held a state; that state was the one before the last
write or the one being written; the floor read was never lower than one read before;
nothing was started that the stand-in verifier had not accepted or that was under the
floor; no trial ran more than its three starts.

[`rf-fuzz`](../rf-fuzz/)'s `update_store` check runs the rules and the store together
through any life of one unit that bytes can spell, and holds them to what is said above
and below.

## An image that was never kept is not started off trial

Until 2026-12-28 rule 3 asked of the other slot's image only what is asked of any image:
the verifier accepted it and it is not below the floor. It passed an image over only on
the start where its trial ended. So when the kept image could not run, the other slot's
image was started, not on trial, and became the kept one, when it was

- an image whose trial ended on an earlier start: it ran out of starts or gave itself up;
- an image written to its slot and never staged, because power went between the two or
  it was given no starts.

Neither completed a handshake or passed a self-test, which requirement 5 asks of an
image before it is kept. `rf-fuzz`'s `update_store` check found this; nothing in the
tests here had.

Now the stored state carries a mark, `unproven`: what the slot that is not kept holds
was offered and has never been kept. `receive` sets it and its result is to be stored
**before the first byte of a new image is written**; `stage` keeps it; the end of a
trial and `abandon` leave it; only `confirm` clears it, when the other slot comes to
hold the image that was kept before. Rule 3 starts nothing from a marked slot. In the
store the mark is a fourth value of the byte that names the trial's slot, and the layout
number went from 1 to 2 (no unit ever wrote layout 1).

What it costs:

- **One more write in an update**, before the image is written (none if the slot is
  already marked).
- **More starts of the recovery image.** A unit whose kept image is damaged while the
  other slot holds an image it never kept now goes to recovery, where before it started
  that image. In the two runs above that is 50,373 starts of the recovery image where
  there were 25,417, and 40,752 where there were 12,640; both runs damage slots far more
  often than a unit would see.
- **A caller that writes an image without storing what `receive` gave** is back to the
  old behaviour for an image never staged. `stage` sets the mark too, so a staged image
  is covered either way. Nothing here can see the order a caller writes in.

A second copy of the factory's image in the other slot still starts when the first is
damaged: nothing was offered into that slot, so it carries no mark.

## Limits

- **Not a verifier.** Whether an image is signed, by whom and with which schemes is the
  caller's answer. In the tests it is a stand-in that says what the test tells it to. The
  signing identity for sensor firmware is not decided, and the cost of the post-quantum
  signature check is measured on an emulated core only
  ([`RF_RECEIVER_FPGA_EXPANSION.md`](../../../docs/hardware/RF_RECEIVER_FPGA_EXPANSION.md),
  section 5.1).
- **Not a first stage, and not firmware.** No processor is chosen. Only a bench calls this
  ([`unit-firmware`](../../../tools/build/htp-probe/unit-firmware/), TEST keys).
- **What is stored must survive a restart and be written whole or not at all.** `store`
  does that on the conditions above, on arrays in a test. No flash, EEPROM or FRAM part
  was written; how a real part behaves when power goes during a write or an erase is
  not measured, and neither is its wear: the run above writes at every start. Storage
  that does not read as something this code wrote starts the recovery image.
- **The floor must be kept where a running image cannot lower it.** Here it is a number the
  caller stores.
- **The recovery image is a name here.** What it contains, how it is protected and how it
  takes an image are not designed.
- **Not run on any processor**, and no stack or code size is recorded.
