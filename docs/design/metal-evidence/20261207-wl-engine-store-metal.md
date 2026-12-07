# ADR 0074 kind 2 on metal: the engine admitted from the signed artifact store (CM5, 2026-12-07)

Bench CM5, 2.4 GHz, three worker cores, re-signed explainer model. Bench features `wlmetal` (admission from the real
store before the worker cores start, floor after the committed boot) and `wl-nobuiltin` (no engine in the image).
One run per row. Logs: `~/heqk-metal-logs/20261207-wlmetal/`.

Before this, only the QEMU boot admitted the engine from the store; the CM5 boot path never called it.

## Rows

| Image | Store | Decision | `[WL-TIMING]` read / verify | Whole decision | `[HBoot-AB]` confirm | `[P-model-real]` |
|---|---|---|---|---|---|---|
| `wlmetal`, engine built in | empty | built-in | none | 136 ms | t = 12,480 ms | 73,860 ms, golden |
| `wlmetal`, engine built in | engine svn 1 | store, half A | 99.4 ms / 3.8 ms | 249 ms | t = 12,592 ms | 73,852 ms, golden |
| `wlmetal,wl-nobuiltin` | engine svn 1 | store, half A | 99.4 ms / 3.8 ms | 249 ms | t = 12,568 ms | 73,929 ms, golden |

- The package: the CM5 engine ELF of the same build (337,056 B), signed with the bench boot key pair by
  `heqk-sign workload` (`--kind 2 --name engine --svn 1 --target cm5-a76`), 345,240 B. Uploaded as `wl_engine`
  through Mission Control and activated (generation 1); the AP image verified both signatures on the device.
- `[P-smp-boot]` and `[P-smp-simd]` PASS with the store engine (330,804 B mapped in the worker tables).
- After the confirm: `[WL] boot committed: svn floors el0-harness 0 engine 1`. The floor write opens only the two
  floor sectors of the store.
- **Size:** the image without the built-in engine is 3,878,152 B against 4,218,120 B: 339,968 B leave the image.
- **Trial window:** the decision adds about 0.25 s before the worker cores start. These bench images confirm at
  about 12.5 s of HBoot's 15 s. The shipping AP image confirms at about 10.6 s, so it has more room, but that
  image has not run with the admission.

## A fault found on the way, and its fix

To accept the upload the bench ran an AP image with `kr2`. With the 345 KB package active, that image panicked on
every boot at `artstore.rs:1106` ("range end index 66048 out of range for slice of length 65536"): the
seal-at-rest migration of the store's group-1 types treated the workload like a configuration file and copied it
through the 64 KiB verify buffer. The image had already committed itself, so there was no network way back. The
engine bench images were not affected (they do not run that boot step).

- Fix in this change: the migration skips workload types (they are public signed code, read as plaintext at boot),
  and `migrate_one` refuses anything that does not fit its buffer instead of indexing past it. `[P-wl-load]` now
  runs the migration with a seal key present and checks that both packages stay plaintext and verifiable.
- Recovery: one rpiboot entry, the main image written in place over both 5 MiB slot files on the boot FAT. Nothing
  else on the eMMC was touched; the evidence log and the store survived.
- The fix has not been re-run on metal with an AP image.

## Not shown

- No AP in these images: the AP-plus-engine rows (throughput and ping during a model job) are still to do.
- One package generation. No update to svn 2, no refused package and no rollback on metal (QEMU gates cover them).
- Kind 1 (`el0-harness`) from the store on metal.
- The keys are the bench boot keys. The workload key of release gate TC-08 does not exist yet.
