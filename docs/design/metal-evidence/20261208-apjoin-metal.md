# KR-11 on the device, first step: one Conductor job joined from the access point loop (CM5, 2026-12-08)

Bench CM5, 2.4 GHz, three worker cores. Bench feature `apjoin` (never shipped; the image never commits its slot).
One run per row. Logs: `~/heqk-metal-logs/20261208-apjoin/`.

Before this, the join (`p0node::Join`) and the harness host ran only in QEMU (`[P-join]`). el0-harness had never
been loaded on a CM5.

## What ran

Image: `hboot,apmc,wifi-bigtx,appersist,wpa3,emmchs,gem-async-tx,smp,conring,idle-deep,ctl-kick-fast,apjoin`,
5,194,056 B. **`neuro` and `ari` are left out**: with the whole shipping line the image is 65,856 B over HBoot's
5,242,880 B limit (see "Size").

| Run | Store | Result |
|---|---|---|
| `apj1c` | engine svn 1, no el0-harness | `[AP-JOIN] SKIP el0-harness: not loaded (Degrade)`; the image stayed up 300 s, the package was uploaded as `wl_harness` and activated (generation 1), then it rebooted to the committed slot |
| `apj2` | engine svn 1, el0-harness svn 1 | `[AP-JOIN] PASS`, below |

`apj2`, in order:

- `[WL-TIMING] wl_harness half A: polled read 44309 us, verify 2674 us -> admitted`; both packages decided in 311 ms,
  before the worker cores start; `[HBoot-AB]` confirm inside the 15 s budget.
- `[COND-METAL] PASS` (the signer's own check, counter 6 -> 7).
- `[AP-JOIN] one job is joined from the access point loop: el0-harness loaded from the store, job 414 B (the issuer's
  fixture), node on worker core 1`
- `[AP-JOIN] PASS ... OpenSession(Some(6)) -> signed 1 (refused None) -> 1 call to the node on a worker core (ran to a
  signed FINAL 0, any other end 1), 1 frames back -> the harness: Finished Some((4, 4, 0, 0)) ... after 4 events,
  3 ledger records, session closed None; 4 loop passes (1 of them found the call still running), longest pass
  3901 us, 23 ms in all; engine jobs 1, harness calls 5 faults 0 restarts 0; owner object 393 B`
- The owner object (the Conductor's `view::render`): `"outcome":"aborted"`, `"answer":"The job did not finish: the
  worker reported an error."`, `"model":"none (answered by the device)"`.
- Then `[OTA] trial healthy ... this bench image never commits`, and the committed image came back (`Cold`).

So on the device: the job issuer's job -> el0-harness in EL0 (the store's signed package) -> a tier-6 session -> the
kernel signer with the device's keys (one real signature inside a job) -> the node's `Worker::begin`, the call handed
to worker core 1, the loop stepped meanwhile, `Worker::finish` -> the frame back -> the harness's own end of the job.
Core 0 was away from the access point loop for at most 3.9 ms in one pass.

## What this does not show

- **No model.** No model is loaded in this image. The worker core refused the call, the node answered with an ERROR
  frame and the harness ended the job as aborted. A verified answer on the device is the next step (a model the
  worker cores can load in an AP image).
- The job is the issuer's fixture, not a detection of that boot.
- The node's replay record was in RAM and its result key was per-boot; both are gone at the reboot. (In the run above the key was derived from the device key with a bench label; the merged code takes 256 bits from the hardware TRNG instead, see "After the run".)
- One job per boot: the join allocates from the bump heap. A dispatcher needs a fixed workspace.
- `session closed None`: the harness did not ask to close the session on this aborted end. Not looked into.
- A call still running at the harness's deadline is not cut (as in `[P-join]`).
- `[SMP beat]` sends an echo job to every worker; with a model call running on one of them this must be changed.
  Not met here (the call took milliseconds).

## Size

| Image | Size | Against 5,242,880 B |
|---|---|---|
| shipping line + `apjoin`, before this change's fix | 5,415,832 B (without #2134) | over |
| shipping line + `apjoin` | 5,308,736 B | 65,856 B over |
| without `neuro` | 5,251,392 B | 8,512 B over |
| without `neuro`, `ari` (the image that ran) | 5,194,056 B | 48,824 B under |

In this change: the job issuer's workspace (53,848 B) left the image's initialised data (its empty value holds
`&str` fields, so it was stored; it is now written in place at first use). The job path itself (harness host, node,
join, issuer and the card contract, the Conductor's worker) costs about 110 KB of code. The whole shipping line with
the dispatcher needs about 66 KB more room.

## Durable state written on the bench

Four trial boots before the change below (`apj1`, `apj1b`, `apj1c`, `apj2`): each ran the signer check (one signature, two refusals, in the
ledger), and `apj2` signed once more inside the job. The Conductor counter went 3 -> 8. The store now holds
`wl_harness` generation 1 (151,896 B, signed with the bench boot key pair); its svn floor is 1.

## After the run

CodeQL flagged the bench label used to derive the node's result key from the device key. The merged code does not
derive that key: it takes 256 bits from the hardware TRNG at boot (no TRNG, no node). The image with this change
(5,194,048 B) ran once more, `apj4`: `[AP-JOIN] PASS`, the same row as `apj2` (4 events, 4 loop passes, longest pass
3948 us, 23 ms in all, `aborted`). The Conductor counter is now 10 (signer check 8 -> 9, the job's signature 9 -> 10).
