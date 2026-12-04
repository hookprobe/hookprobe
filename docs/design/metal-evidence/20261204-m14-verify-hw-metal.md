# M1.4 on the CM5: the model verify on the SHA2 instructions (2026-12-04)

Bench image `smpengine,modelreal,enginepair,modeltwo,emmchs`, built from this branch merged with `m15-two-models`
(#1976), image sha256 `df0b828d7c46abb3…`, by OTA into the trial slot; the bench returned to `main-73ae82696`
afterwards. Rows: `20261204-m14-verify-hw-rows.txt`. Full log on fortress:
`~/heqk-metal-logs/20261204-m14b-m15-verify-hw-two-models/`.

## Result

| Step, per 1.1 GB model | Before | Now |
|---|---|---|
| Verify on core 0 (signature + 551 Merkle leaves of 2 MiB) | 7,982 ms (software SHA-256, 141 MB/s) | **752 ms** (SHA2 instructions, 1,536 MB/s) |
| The same with one flipped byte | refused in 3,995 ms | refused in 377 ms |
| eMMC read of the container (with `emmchs`, already shipped) | 186.5 s in the legacy mode | 24.7 s (45.7 MB/s) |
| Read + verify | 194.5 s | **25.4 s** |

- Both models gave the same 752 ms, the first at the firmware's 1,500 MHz and the second after the raise to
  2,400 MHz: at this rate the verify is bound by memory, not by the clock.
- The tamper cases still refuse: a byte flipped before the verify, and a byte flipped after it (the seal goes
  stale and the publish is refused).
- With both models and their answers: `[P-model-real]` 93.5 s byte-identical; `[P-model-two] PASS` (investigate
  75.2 s, explain 93.5 s, twice, every answer the build host's).

## What decides a digest

Unchanged. Core 0 computes the RFC 6962 leaf (one zero byte, then the segment) from the bytes in the region and
`neuro_hnx::Loader::accept_hashed` compares it with the table under the verified signature. The loader still
decides which digest is accepted; only who runs SHA-256 over the bytes moved.

## The plan's target and what is left of M1.4

The plan asked for the verify at least 3 times faster by hashing the leaves on all free cores. One core with the
instructions gives 10.6 times, and the read (24.7 s) is now 97 % of the load. Spreading 0.75 s over three cores
would save about half a second of a 25 s load, so the parallel form is not worth its complexity now; the next
gain in load time is in the eMMC read (HS200) or in not reading at all (a model kept across a warm reboot).
