# Metal evidence: a model job while the storage service walks the disk (CM5, 2026-12-16)

**Row:** `[P-model-walk]` (bench feature `walkrow`), asked by Neuro / Conductor on #1815: "the reference job with a
storage walk running on the same box, with the job time and the walk's time beside their idle figures".

**Board:** the bench CM5, eMMC layout after the 2026-12-16 factory run:
- p3 = model volume, gen 1, HRL explainer container;
- p4 = storage volume (MBR type 0xDD).

**Image:** `walk3` (features `smpengine,modelreal,emmchs,soctemp,prof,enginepair,walkrow` on top of `b22f59019`), boot id `6eecd88c5f114710`, written to both slots and
trial-booted (`[HBoot-AB] PASS`). The bench went back to the lensmain slots afterwards (`[HBoot-AB] PASS`).

**What the row does**
- Formats the storage volume (p4) and fills it with 1,500 blocks: a commit every 48 puts (the engine's write queue holds 64), then a reclaim.
- Runs one walk idle: a reclaim plus a scrub that reads every block back.
- Runs the explainer's reference job three times on 3 cores: idle, with walks on core 0 between polls of the job, then idle again.

**Result: PASS**

| | idle | with walks | change |
|---|---|---|---|
| model job | 34,227 ms, then 33,433 ms | 34,523 ms | +2.0 % against the idle mean |
| one walk | 822 ms (1,535 block reads) | 1,113 ms (31 walks during the job) | +35.4 % |

- Every answer was the golden one, every block read back, and the helpers stopped cleanly.
- SoC 46.3–52.9 °C across the three jobs; ARM clock set to 2,400 MHz.
- The measured clock (`GET_CLOCK_MEASURED`) and the throttle bits (`GET_THROTTLED`) came back empty (0 MHz, 0xffffffff) on this firmware path. The row prints them as read; this is not explained yet.

**Fill fix found on the way:**
- walk1 committed every 250 puts, and a put was refused.
- walk2 committed every 16, but put 314 was refused with status 13 (full): each commit leaves the previous map behind, and nothing reclaimed it during the fill.
- walk3 reclaims after each commit, and the fill completes (1,500 blocks in 79,002 ms).

**Serial log (excerpt)**

```
C [HBoot-AB] PASS — trial boot confirmed; EL2 watchdog disarmed, slot committed [BOOT-TIMING] t=+12137 ms (watchdog budget 15 s)
 [P-model-emmc] PASS after the commit (load started t=+12149 ms): model volume p3 at LBA 2097152 (half at 2097216, gen 1), 1155242240 B read by eMMC in 276 runs in 24648 ms (45771 KiB/s, metal), KERNEL-VERIFIED in RAM (HNX signature + every Merkle segment; a byte flipped before or after verify refused), published in the window at 0x40000000; core 2 admitted the REFERENCE model IN PLACE (NEON+DotPr
 [P-model-real] PASS the REAL model (reference HNX, in place) on core 2 (NEON+DotProd kernels), one ENGINE_INFER from an empty cache: answer 586 B, BYTE-IDENTICAL to the build host's 586 B: yes; status 0x0; prompt 2826 B in 70 prefill passes (up to 16 tokens each; the engine reports passes, not prompt tokens), 184 answer tokens in 183 answer passes (0 prompt tokens reused); total 99123 ms; prompt 
 model-walk: the storage volume formatted and filled with 1500 blocks in 79002 ms
 model-walk: one walk idle (reclaim + scrub of 1500 blocks): 822 ms, 1535 block reads
 model-walk: before an idle job: soc 46.3 C, ARM clock set 2400 MHz measured 0 MHz, throttle bits 0xffffffff
 model-walk: after it: soc 50.7 C, ARM clock set 2400 MHz measured 0 MHz, throttle bits 0xffffffff
 model-walk: job 1 (idle): 34227 ms on 3 core(s), golden answer true
 model-walk: before the job with walks: soc 50.7 C, ARM clock set 2400 MHz measured 0 MHz, throttle bits 0xffffffff
 model-walk: after it: soc 50.1 C, ARM clock set 2400 MHz measured 0 MHz, throttle bits 0xffffffff
 model-walk: job 2 (with walks): 34523 ms on 3 core(s), golden answer true (walks below)
 model-walk: 31 walks during the job, 1113 ms each on average (idle 822 ms)
 model-walk: before an idle job: soc 50.1 C, ARM clock set 2400 MHz measured 0 MHz, throttle bits 0xffffffff
 model-walk: after it: soc 52.9 C, ARM clock set 2400 MHz measured 0 MHz, throttle bits 0xffffffff
 model-walk: job 3 (idle): 33433 ms on 3 core(s), golden answer true
 [P-model-walk] PASS a model job while the storage service walks the disk (eMMC volume, 1500 blocks, reclaim + scrub): job idle 34227 ms then 33433 ms, with walks 34523 ms (+2.0 % against the idle mean); a walk idle 822 ms, during the job 1113 ms (+35.4 %, 31 walks); every answer golden true, every block read back true, helpers stopped cleanly true; throttle bits at the ends 0xffffffff 0xffffffff 
C [HBoot-AB] PASS — trial boot confirmed; EL2 watchdog disarmed, slot committed [BOOT-TIMING] t=+10622 ms (watchdog budget 15 s)
```
