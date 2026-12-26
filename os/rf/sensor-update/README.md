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

## Limits

- **Not a verifier.** Whether an image is signed, by whom and with which schemes is the
  caller's answer. In the tests it is a stand-in that says what the test tells it to. The
  signing identity for sensor firmware is not decided, and the cost of the post-quantum
  signature check on a unit's processor is not measured.
- **Not a first stage, and not firmware.** No processor is chosen. Nothing calls this.
- **What is stored must survive a restart and be written whole or not at all.** A torn write
  is not modelled. Storage that does not read as something this code wrote starts the
  recovery image.
- **The floor must be kept where a running image cannot lower it.** Here it is a number the
  caller stores.
- **The recovery image is a name here.** What it contains, how it is protected and how it
  takes an image are not designed.
- **Not run on any processor**, and no stack or code size is recorded.
