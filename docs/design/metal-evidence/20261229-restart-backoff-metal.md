# F-07: waiting after repeated crashes, on the CM5 (2026-12-29)

**Result: PASS, 39 of 39 checks.** After the fourth crash in a row the CM5 waits before it starts again, longer each time,
and 15 minutes of running clear the count.

| Crash in a row | Wait wanted | Wait measured | Serves again after it | Resets during or after the wait |
|---|---|---|---|---|
| 1, 2, 3 | none | not measured, the device says 0 s | yes | none |
| 4 | 60 s | 59 s | yes | none |
| 5 | 300 s | 300 s | yes | none |
| 6 | 900 s | 900 s | yes | none |
| the next one, after 15 minutes of running | none, it is number one again | none | yes | not checked for this one |

Halfway through each wait Mission Control does not answer. After it, `/api/health` gives the count and the wait.

## What was run

- **Unit:** the bench CM5. 11:56:56Z to 12:47:55Z, one run, nothing repeated. The unit was not switched off during it.
- **Check:** `tools/diagnostics/cm5-restart-ladder-check.sh`. Each crash is one owner-signed request to the bench command
  `wifi heal-test panic`.
- **Image:** the shipping features plus bench features. Commit `50466f242`, that is `6a4a707d3` of `main` and a Wi-Fi change
  that did not work and is not proposed for `main`. The files of the wait (`rstbackoff.rs`, `crashrec.rs`, `rtwdog.rs`) and
  the check are the same as on `main` on this day. Payload 2,884,856 B, sha256
  `18d5a9d8612384b5cc1a8047f38c4d29331114c32f9196d4785b9211f9e44619`; image file sha256
  `f247704cb67fc832010c4b94bec1391a0e69b8392699d6fc952526b065d7a271`.
- **Before the crashes** the same unit had gone through six deliberate Wi-Fi freezes on this image.

The device's own lines at the end:

```
 [RESTART-BACKOFF] the wait of 900 s is over (900 watchdog pets): the boot goes on
 [RESTART-BACKOFF] 15 min without a crash: the count of crashes in a row (it was 6) is cleared
 [RESTART-BACKOFF] slot a: 1 crash(es) in a row; the record before this boot: slot a count 0; wait before this boot goes on: 0 s
```

## The earlier run

On 2026-12-28 the check gave 33 of 39. The six failures were check N.6, "exactly one boot after the crash", after each of the
first six crashes. The check had also counted the words "the record before this boot:" in the device's own line, so it
read two boots where the serial log shows one. #3207 corrected the check. That run stays a failure in the log; this is a new one.

## Not covered

- The shipping image itself: it has no command that makes it crash.
- A power cycle during a wait, a boot on trial, and a crash that is a kernel fault or a watchdog reset.
- It changes no gate line and no score.
