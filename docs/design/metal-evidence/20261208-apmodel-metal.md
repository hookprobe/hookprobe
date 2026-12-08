# A verified answer on the device: the model loaded while the access point serves, the job joined from its loop (CM5, 2026-12-08)

Bench CM5, 2.4 GHz, three worker cores, the explainer model already on the eMMC model volume (p3, generation 3,
1,155,242,240 B, signed with the build's test key). Bench feature `apmodel` (never shipped; the image never commits
its slot). One run. Log: `~/heqk-metal-logs/20261208-apjoin/serial-apm1.txt`.

Before this, a model ran on the CM5 only in the gates image (no access point), and the access point image's job
(`apjoin`, `20261208-apjoin-metal.md`) ended as aborted because it had no model.

## What ran

Image: `hboot,apmc,wifi-bigtx,appersist,wpa3,emmchs,gem-async-tx,smp,conring,idle-deep,ctl-kick-fast,apmodel`,
5,218,624 B (24,256 B under HBoot's limit). **`neuro` and `ari` are left out**, as in the `apjoin` run.

In order, from the serial log:

| Step | Line | Figure |
|---|---|---|
| Before the workers start | `[AP-MODEL] reserved ...` | window 0x4000_0000..0xA000_0000 (1,536 MiB), arena 0xC000_0000 + 474 MiB for worker core 1 |
| Boot | `[SMP] PASS cores=4`, `[SMP-ENGINE] PASS`, `[HBoot-AB] PASS` at t = 11,023 ms | engine and el0-harness from the store |
| Trial healthy | `[AP-JOIN] the trial is healthy: the model load begins` | |
| Read | `[AP-MODEL] 1155242240 B read in 25768 ms over 4407 loop passes (longest pass 6587 us)` | 256 KiB per pass, about 44 MiB/s |
| Verify | `model-verify: 1155217664 B on core 0 in 753 ms`; the step as a whole 1,058 ms | the loop did not run for that time |
| Admit | `[AP-MODEL] PASS the model (generation 3) is admitted in place on worker core 1 in 244 ms (arena need 496586144 B), 27 s after the load began` | |
| Job | `[AP-JOIN] PASS ... 1 call to the node on a worker core (ran to a signed FINAL 1, any other end 0), 2 frames back -> the harness: Finished Some((1, 0, 5, 2))` | 95,955 ms in all; 635,202 loop passes, the longest 3,911 us |

The owner object (the Conductor's `view::render`) says `"outcome":"verified"`, `"verdict":"suspicious"`,
`"decided_by":"rule"`, `"status":"valid"`, `"severity":"medium"`, evidence `F1`, entities `H1`, `R1`, model
`heqk-engine::00b1d48869710cab`, with the model's summary as the answer (1,053 B).

So on one image, with the access point up: the issuer's job -> el0-harness (EL0, from the store) -> the device signer
-> the node's call on worker core 1 with the real model -> a signed FINAL -> the harness verified the answer. Core 0
came back to the access point loop after every step; while the model ran it passed the loop about 6,600 times a
second.

During the run one Wi-Fi client stayed associated and keyed, `[SMP beat]` showed 3 of 3 workers every time (a
worker that is running a call is not sent the echo in this image), and there was no fault, restart or DEGRADED line.
The committed image came back afterwards (`Cold`).

## What this does not show

- **Throughput and latency while the model is read or runs were not measured.** During the 26 s read each loop pass
  takes up to 6.6 ms; the verify stops the loop once for about 1.06 s. Both need a bench row, and the verify
  belongs on a worker core.
- The job is the issuer's fixture, not a detection of that boot. The answer was not compared with the build
  host's bytes (the gates image's `[P-model-real]` does that for its own prompt).
- One worker core ran the call (95 s for this job). The two-core and three-core forms (KR-5, M1) are not wired
  into this image.
- The model is trusted under the build's test key. A release model needs the vendor key (KR-9).
- As in `apjoin`: replay record in RAM, a per-boot result key, one job per boot, no cut of a call at the harness's
  deadline, `session closed None` not looked into.
- The image does not hold the whole shipping line (no `neuro`, no `ari`).

## Durable state written on the bench

The signer check and the job's signature: the Conductor counter went 10 -> 12. The eMMC model volume was read only.
