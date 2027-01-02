# REL-08a: a hard Wi-Fi freeze ends by itself within 8 s, on the CM5 (2027-01-01)

**Result: PASS, 12 of 12.** Each injected hard freeze ended with one firmware reload, and the station was back in 7.0 to
7.5 s. The mark is 8.0 s, for every run. The cause inside the vendor's radio firmware is not known: this record shows
that a freeze is contained, not that it no longer happens.

| Run | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Freeze + outage, s | 7.5 | 7.3 | 7.3 | 7.0 | 7.5 | 7.5 | 7.5 | 7.3 | 7.5 | 7.3 | 7.3 | 7.5 |

The freeze part is 5.0 s in every run: that is when the device decides to reload the firmware (#2970). The rest is the time
without an answer that the station measured, with about four pings a second. The times were computed a second time from
the raw ping data, by another script, with the same result.

## What was run

- **Unit:** the bench CM5, 10:55Z to 11:44Z. Twelve freezes, two after each of six starts. None was left out or repeated.
- **Check:** `tools/diagnostics/cm5-heal-dead-check.sh`, eight checks for each freeze, in the version that keeps its raw data.
- **The plan** was saved before the update began, and the 8 s mark is older than the image.
- **Runs 2, 4, 6, 8, 10 and 12** also had a control read that ended too early, injected on purpose. They count like the others.
- **Image:** a bench image, not the shipping payload: the shipping features plus bench features, development keys, commit
  `50a7194e9`. Its source is that of #3479 on `main`; only the nightly test table differs. Image file 5,206,984 B, sha256
  `b51a1c3ba90237b7f53a9a097da89a7645421ba72bfcd337ff35325d797ef41f`.
- **After it, on the same image:** one hour of mixed traffic, 18 of 18 cycles, no crash, no restart.

## The slow uploads of 2026-12-31

In one hour run the radio chip reported bus errors, and uploads fell from 109 to 3 Mbit/s for about 13 minutes until a
firmware reload repaired them. The device now reloads after three such faults within five minutes, before it was one
minute. Three faults counted on purpose, too far apart for the old window, ended in one reload in 3 of 3 runs (2026-12-31 and
2027-01-01, three earlier images). That raises the counter; no real fault was made in the chip. The errors have not come back in the twelve
hour runs of 2027-01-01 and 2027-01-02, so the repair is not proven on a real one. Why the chip reported them is not known.

## The runs before it failed

On the way here 13 images missed the mark in at least one run. In the last three larger series before this one, 6 of 12, 4 of 8
and 1 of 6 freezes were within 8 s. The longest returns were about 25 s, and one freeze ended in a restart of the device
(53 s). Two causes were found in our own code: messages of the radio that were looked at too late, and console output that
held the loop for up to 0.5 s. Both are fixed on `main` (#3477, #3479). Those runs stay failures.

## Not shown here

- **The radio itself still works during an injected freeze.** What is injected is what the device sees: a closed transmit
  window and a control path that does not answer. How long a radio that is really dead takes to reload is not measured.
  The last natural freeze on record, on 2026-12-26, took 9.75 s, before these changes. None has come since, so the 8 s
  are shown on freezes made on purpose only.
- **One station** was measured. Another one was connected. Phones and laptops may take longer to return.
- **The reload code changed a little after these twelve runs** (#3527: the kernel itself reads the controller's registers
  during a reload). Three later bench images, in which the four files for the radio,
  its recovery, the login and the console are those of `main`, were given one
  freeze each, and all three were back within 8 s (7.4, 7.1 and 7.1 s).

The machine-read lines for the release gate:

```
HARD-FREEZE: PASS 12/12 longest=7.5s limit=8.0s reloads=12 bounces=0 self-restarts=0
BUS-FAULTS: PASS 3/3 reloads=3
```
