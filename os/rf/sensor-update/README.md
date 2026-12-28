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
3. Otherwise the other slot is, unless it holds the image whose trial just ended.
4. Otherwise the recovery image is.

While running: an offer below the floor is refused, and any offer while a trial runs
(`offer`); a new image is only ever written to the slot that is not kept (`stage`); the
floor rises to an image's version counter when that image is kept (`confirm`), not before;
a failed self-test ends a trial at once (`abandon`).

Two consequences, each a test:

- **A trial that fails can go back**, because the floor did not move when the trial began.
- **A signed older image does not come back.** If the kept image is damaged and the other
  slot holds the version before it, the unit starts the recovery image, not the older one.
  That is the price of refusing a rollback, and it is the reason a recovery image is needed.

## What the tests show

Eleven scenes, and one run of 400,000 starts with random offers, damaged slots, signed
older images in place of the one offered, and trials confirmed, failed or left alone. In
that run:

| | |
|---|---|
| Images kept | 40,267 |
| Trials that ran out of starts | 3,924 |
| Older offers refused | 40,006 |
| Starts of the recovery image | 25,417 |

and at every start: nothing was started that the stand-in verifier had not accepted;
nothing below the highest version ever kept; no trial more than its three starts
unconfirmed; the floor never went down; and the recovery image only when the kept slot
could not run.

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
| Writes | 299,941 |
| Writes cut | 59,866 |
| Cut writes that left the new state whole | 16 |
| Power losses before anything was started | 40,110 |
| Images kept | 10,586 |
| Starts of the recovery image | 12,640 |

and at every power-on: the store held a state; that state was the one before the last
write or the one being written; the floor read was never lower than one read before;
nothing was started that the stand-in verifier had not accepted or that was under the
floor; no trial ran more than its three starts.

[`rf-fuzz`](../rf-fuzz/)'s `update_store` check runs the rules and the store together
through any life of one unit that bytes can spell, and holds them to what is said above.

## An image that was never kept can start without a trial

Rule 3 starts the other slot when the kept image cannot run, and asks of it only what is
asked of any image: the verifier accepted it and it is not below the floor. It does not
ask where the image came from. So the other slot's image is started, not on trial, and
becomes the kept one, when it is

- an image whose trial ended on an earlier start: it ran out of starts or gave itself up.
  Only on the start where the trial ends is it passed over; one start later nothing
  remembers it;
- an image written to its slot and never staged, because power went between the two or
  it was given no starts.

Neither completed a handshake or passed a self-test, which requirement 5 asks of an
image before it is kept. The floor does not rise for it, so a kept-grade image can still
replace it. `rf-fuzz` found this (its seeds
`an-image-that-gave-its-trial-up-and-the-kept-one-is-damaged`,
`damaged-during-a-trial` and `the-kept-image-is-damaged-and-the-other-runs` show it, and
its check counts such starts and does not forbid them).

**It is left as it is, for a decision.** Starting the recovery image there instead needs
the store to remember that the other slot's image is unproven, from before the image is
written until it is kept: one more thing stored, and one more write in an update's
steps. Dropping rule 3 would do it with nothing stored, and would also take away the
start of a second copy of the factory's image when the first is damaged.

## Limits

- **Not a verifier.** Whether an image is signed, by whom and with which schemes is the
  caller's answer. In the tests it is a stand-in that says what the test tells it to. The
  signing identity for sensor firmware is not decided, and the cost of the post-quantum
  signature check on a unit's processor is not measured.
- **Not a first stage, and not firmware.** No processor is chosen. Nothing calls this.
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
