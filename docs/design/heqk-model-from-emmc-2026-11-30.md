<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Design note: a real model from the CM5's eMMC (P4)

**Status:** approved by the kernel architect (2026-11-30) with conditions C1–C4, folded in below. Phase 1 may start.
**Canon:** ADR 0061 (M1/M4/R5), ADR 0060 (S2b), ADR 0074 (accepted 2026-11-30).
**Scope:** the bench CM5: 4 GiB RAM, about 64 GB eMMC, no NVMe. QEMU keeps `[P-mem-model]` over NVMe/virtio.
**Goal:** the first tokens/s for a real model on an A76 worker core.

## What the code says today (the constraints)

| Fact | Where | Consequence |
|---|---|---|
| The worker-engine `load` copies the whole bundle into its private 4 MiB arena, then verifies it there | `worker-engine/src/main.rs:115-142` | A real model (hundreds of MB) is refused wherever it is stored. It must run **in place**. |
| The Conductor's engine already takes the model separately from the arena (`InferArgs { model, arena, … }`) | `engine-entry/src/lib.rs:363` | In place is a **kernel-side** change to `worker-engine`; no Conductor API change. |
| The arena is `ARENA_BYTES` = 4 MiB of kernel .bss per worker | `smp.rs:455` | A real model's `arena_need` (KV cache, scratch) will not fit; arenas must come from RAM, sized by admission. |
| eMMC is PIO, 1-bit, 25 MHz, no `CMD6`; `CMD18` is at most 0xFFFF blocks | `emmc.rs:9-13, 51, 325` | About **3 MB/s**: 500 MB takes about 3 min. That must not run inside HBoot's 15 s trial watchdog. |
| Uploads use 2 KiB HTTP chunks into the 20 MiB Staging region | `upload.rs`, `httpreq.rs:7` | No current upload type can carry a model. |
| The disk image ends at LBA 1,048,576 (512 MiB); the eMMC has 122,142,720 sectors | `make-cm5-heqk-disk.sh`; flashstub metal log | About 59 GiB is unallocated after p2. |
| GB1..3 (0x4000_0000..0x1_0000_0000) is mapped Normal and assigned to nothing | `mmu_cm5.rs`; no constant uses it | Room for the model region below 4 GiB. |
| `set_model_region` is identity-mapped in worker tables; the engine image is at VA 0xB000_0000 | `smp.rs:546-607` | The model region must not cover 0xB000_0000..+2 MiB. |

## (a) Where it lives

- **A third MBR partition, p3, type `0xDB` ("HQ model", read-only to the kernel)**, after p2. It holds two halves,
  A and B, of **`MODEL_HALF` = 2 GiB** each (4 GiB in total).
- Its start is **not a fixed LBA**. It is the first 1 GiB boundary after the end of every existing partition, as
  read from that card's MBR (C1). With the factory default it is LBA 2,097,152. The kernel finds p3 by its type
  in the MBR, as `datavolume_from_mbr` finds p2.
- Each half has a 1-sector header (`HQMODEL1`: offsets, lengths, total, generation) followed by the container
  exactly as `tools/build/worker-engine-model` writes it.
- A manifest sector at the start of p3 names the active half and its generation. Writes follow the artstore
  pattern: write the inactive half, read it back, flip the manifest.
- Not in DataVolume, as the architect asked. p2's layout does not change.
- **One `Emmc` per consumer:** the model loader probes its own handle. Its Gate 2 is armed only for p3 during an
  upload, and never otherwise.
- **Adding p3 on existing cards (decided: an attended one-time write, see C1).**
  - New cards get p3 from `make-cm5-heqk-disk.sh --model-gib N`.
  - The bench card has only p1 and p2. Writing LBA 0 (the MBR) is a new boot-chain write surface.
  - Proposal: **do not** write the MBR from the kernel. The bench card gets p3 once by the operator, through the
    flash stub (ADR 0070) or rpiboot. Every later model change goes through the upload path (b).
  - Alternative (worse): a fixed LBA range after p2 with no partition entry. It is fragile against disk sizes, and
    `fsck`-style tools cannot see it.

## (b) How the container gets there

- **New upload type `model`, with its own write path.** It keeps the same owner session flow:
  begin → chunk → finish → activate.
  - `begin` declares the size (≤ `MODEL_HALF`) and the generation.
  - `chunk` writes straight into the **inactive p3 half**, not Staging, hashing as it goes.
  - `finish` checks the HNX prefix and the hybrid signature (c), and refuses a generation below the active one
    (anti-rollback).
  - `activate` needs the owner-signed HQMGMT1 envelope bound to the type, the generation and the digest; then the
    manifest flips. Rollback and revert work as for packs: A/B, the previous half kept.
- **Chunk size.** 2 KiB per HTTP request would mean about 250,000 requests for 500 MB. The `model` type gets a
  larger body cap on its chunk route only (64 KiB, written as `CMD24` runs; `p15-write` stays the gate). The
  generic 1 KiB / 2 KiB body caps stay for every other route.
- **Throughput.** It is bounded by eMMC writes, not the network. The upload runs as a background owner job
  (like `os_image`'s `GET /api/upload/job`) and never blocks the AP loop.
- **First metal measurement.** If the upload path is not ready, the operator can write the first container
  together with the p3 partition through the flash stub (an attended bench step). The upload path is the product
  path and is built in the same phase.

## (c) Verify: kind and key

- A model is **data, not code**. The engine code is kind 2 (boot trust root, ADR 0074). The weights fall under
  ADR 0061 R5, decided 2026-11-30 together with ADR 0074 kind 1: **vendor root only**.
- **Hybrid signature on the container.** An `HQMSIG1` sector in each half carries the hybrid Ed25519 + SLH-DSA
  signature (`boot_abi::verify`) over `"HQ-model-v1" ‖ gen ‖ sha256(HNX prefix)`, against the vendor root.
  The HNX prefix already binds the Merkle root of every 64 KiB bundle segment, so one hybrid signature over the
  prefix covers the whole model.
- Today's HNX signature (Ed25519 over `test/hnx`, the test key) stays the engine's own check. On device the
  trusted key becomes the vendor key. The HNX target is `CM5_A76`, the licence `LicenseRef-HookProbe-HRL-1.0`, and `min_svn`
  the anti-rollback floor.
- **Verified once, by core 0, in place.**
  - The loader reads the half into the RAM region (d) in `CMD18` runs.
  - `Loader::accept_in_place` runs per 64 KiB segment as the data arrives.
  - `admit_reserve` checks the model and arena against the region and the arena budget.
  - Only then does `smp::set_model_region` publish it to the workers. A single bad segment means the region is
    never published (Degrade: "no model: <reason>").
- **The worker does not re-copy.** `worker-engine` gains an in-place load: when `EngineLoad` points into the
  published region, it passes the region as `InferArgs.model` (read-only, already verified by core 0) and uses its
  arena only for `arena_need`. Today's copy path stays for the embedded gate model.

## (d) The RAM region below 4 GiB

- **Model region:** `0x4000_0000 .. 0xA000_0000` (1.5 GiB). It lies in GB1..2 and ends below `ENGINE_VA`
  (0xB000_0000), so the identity map in worker tables cannot collide with the engine image.
- **Worker arenas (for a real model):** `0xA020_0000 .. 0xB000_0000` is too tight next to the engine VA. Use
  `0xC000_0000 .. 0x1_0000_0000` (GB3, 1 GiB) for up to 4 per-worker arenas, sized by admission
  (`arena_need` + result) instead of the fixed 4 MiB .bss. The .bss arenas stay for the gate model.
- **Coexistence:**
  - The frame pool is `0x3000_0000..0x3800_0000` in GB0; the kernel image, crashrec, BootInfo and the DTB are all
    in GB0. None of them overlap GB1..3.
  - The region and the arenas are checked against the DTB's memory ranges **and `/reserved-memory`**:
    `[P-mem-discover]` prints the individual ranges (it prints only totals today). Metal reports 4092 of 4096 MiB,
    and where the missing 4 MiB lies has not been logged yet.
- **Admission (ADR 0061 D4):** `admit_reserve` uses `avail = region_len` and `arena_cap = the GB3 budget / workers`.
  Its "above 4 GiB" wording becomes the region's name.
- **8 GiB parts (M1, later):** the same code with the region above 4 GiB, once HBoot stage-2 and `mmu_cm5` map it
  Normal.

## (e) Gate rows and QEMU parity

| Row | QEMU | CM5 metal |
|---|---|---|
| `[P-model-store]` p3 manifest, A/B halves, upload `model` begin → chunk → finish → activate, rollback, wrong signature / old generation / oversize refused | yes: a virtio disk with p3; the same upload code over `hal::BlockDev` | yes |
| `[P-mem-model-low]` the region below 4 GiB, read in `CMD18` runs (QEMU: virtio), verified in place segment by segment, a tamper refused, published to the workers | yes: `ModelDisk` gains a `BlockDev` variant shared with eMMC | yes, with the load time and MB/s |
| `[P-smp-engine-inplace]` the worker runs a published model in place (no copy), with an arena from the GB3 budget; the answer byte-identical to the build host | yes: the gate model through the in-place path | yes |
| `[P-model-real]` a real model: tokens/s per core (NEON+DotProd vs scalar), time to first token | no (TCG figures mean nothing) | yes, bench only |

- QEMU keeps `[P-mem-model]` above 4 GiB over NVMe/virtio as it is.
- The new low-region path runs in QEMU too, but at a different base. QEMU `virt`'s RAM starts at 0x4000_0000 and
  the kernel loads there, so CM5's 0x4000_0000 is not free on QEMU. The region base is a per-platform constant,
  checked at boot against the discovered RAM ranges and the kernel's own extent:
  - CM5: 0x4000_0000;
  - QEMU: a 2 MiB-aligned base above the kernel and its pools, below 0xB000_0000, with `-m` large enough.

  The code path is the same.
- **Ordering at boot.** The model load runs **after** `[HBoot-AB]` commits the slot, as a background core-0 task
  that yields to the AP loop. It must never extend the trial window.

## Open questions for the architect

1. p3 on the bench card: an attended flash-stub write (proposed), or a fixed LBA range with no partition entry?
2. The `model` upload's 64 KiB chunk route: acceptable as a per-route body cap, or a different transport?
3. The eMMC speed: 4/8-bit bus plus HS52 (`CMD6`) would give about 15–25× (roughly 50 MB/s). It is a driver change
   in `emmc.rs` (not read-only use), so a separate proposal. Is it worth doing before `[P-model-real]`?
4. Which real model? The Conductor (hookprobes) picks it: a signed HNX bundle within 1.5 GiB and an `arena_need`
   that fits the GB3 budget. I'll ask through `WORKER_CORE_SYNC.md`.

## Phasing (after agreement)

1. `[P-mem-model-low]` + `[P-smp-engine-inplace]`: QEMU first, then one OTA metal slot with the gate model through
   the region (p3 written by the operator once).
2. `[P-model-store]`: the `model` upload type.
3. `[P-model-real]`: once the Conductor's model exists; a bench slot.
4. KR-2 (ADR 0074 a+b) runs alongside on its own branch. Its plan goes to the architect before code.

## Architect's conditions (2026-11-30), folded in

### C1: the layout is proven before anything is written

**The disk factory** (`make-cm5-heqk-disk.sh`, `SIZE_MIB` default 512, `--size-mib N` ≥ 128):

| Range (LBA) | What | Fixed by |
|---|---|---|
| 0 | MBR | — |
| 2016..2047 | keystore window (outside every partition) | `make-cm5-heqk-disk.sh:9, 337` |
| 8192..139,263 | p1 FAT32 (64 MiB): `heqk8-a/b.img` (the OTA slots are **files in p1**), config, signed .TXT/.SIG | `:234, 239` |
| 139,264..`TOTAL` | p2 `0xDA` DataVolume, whole: ReachFloor, Header, G19Ctr, P0Replay, AriLog, Journal, Store, Staging (20 MiB), **Evidence to the end of p2** | `:236, 240`; `datavol.rs:11-41` |
| `TOTAL` = `SIZE_MIB`·2048 (1,048,576 by default) .. end of eMMC | unallocated (the bench eMMC has 122,142,720 sectors) | — |

- **DataVolume never lives outside p2.** `DataVol::from_mbr` takes its bounds from the p2 entry, and every
  sub-region is checked to lie inside them (`datavol.rs:65-69, 130-140`).
- **No OTA slot lives in raw LBA space.** The A and B images are files in p1.
- **RPMB and the boot partitions are separate eMMC hardware partitions** (selected through EXT_CSD
  PARTITION_CONFIG). They are not in the user-area LBA space p3 lives in, so no LBA can collide with them.
  `hboot/src/rollback.rs` and `rpmb.rs` use RPMB only through that selection.
- **Rule:** `p3_start = align_up(max(end of every MBR entry), 2,097,152)`, and `p3_start + 2·MODEL_HALF + 1 ≤
  sec_count`. With `--size-mib 512` that gives LBA 2,097,152. With a larger `--size-mib` it moves up, so p3 never
  overlaps p2/Evidence on any card.
- **The bench card.** Its MBR is not recorded in any log in the repo, so **the attended write reads it first**:
  1. Over the flash stub (ADR 0070), read LBA 0 and print the four entries; read and hash p1 and p2
     (sha256 over their LBA ranges).
  2. Compute `p3_start` by the rule; refuse if it does not fit.
  3. Write one MBR entry (the first free slot) for p3, and p3's manifest sector. Nothing else.
  4. Read back LBA 0 and re-hash p1 and p2. Pass only if the p1 and p2 entries are byte-identical, the hashes are
     unchanged, and p3 matches.

  The steps and the before/after read-back go into the runbook. It needs no owner re-enrolment.
- **The kernel side.** `modelvol::from_mbr` accepts p3 only if it is disjoint from p1, p2 and the keystore window,
  starts ≥ the end of p2, and lies inside `sec_count`. Otherwise "no model volume: <reason>" (Degrade). The kernel
  never writes LBA 0.

### C2: verify what is in RAM

- Bytes go eMMC → the low region, in `CMD18` runs. The HNX Merkle check (`accept_in_place`) and the prefix
  signature are computed **over the region's bytes after the copy**, never over a separate stream buffer.
- The region is published (`smp::set_model_region`) only after the whole region verifies.
- After publish it is mapped **read-only** in every worker table (Normal, PXN|UXN, as today). Core 0 does not
  write it until the next admission, which **unpublishes first**: workers quiesce, the region is dropped from their
  tables, and the TLB is invalidated.
- **Gate:** `[P-model-tamper-after]` flips one byte in the region after verify and before publish. It must be
  refused (a re-verify of the flipped segment at publish fails), and the region is never published.
- **What protects the region after publish.**
  - Workers map it read-only.
  - Core 0 still maps GB1..3 as 1 GiB Normal RW blocks, so it *could* write. The protection is that no kernel code
    path writes the region except the loader task, and the loader refuses to write while the region is published.
  - The gate proves that refusal: a write through the loader API after publish returns "published".
  - Making core 0's own mapping of the region read-only would need GB1..2 split into 2 MiB blocks in `mmu_cm5`.
    That is noted as a follow-up hardening item, not part of phase 1.

### C3: the trial window is unchanged

- The background load starts only after `[HBoot-AB]` has committed the slot. It is a core-0 task that yields
  between `CMD18` runs, can be cancelled (owner request, or an upload/activation of a new model), and holds only
  its own `Emmc` handle: no lock the packet path takes.
- **Gate:** `[P-model-boot-budget]` runs with p3 present and a full half active. The `[BOOT-TIMING]` commit time
  must stay within the P3/P4 baseline (+10,976 / +12,612 ms) and inside 15 s. The load's first `CMD18` must print
  after the commit line.

### C4: memory is checked against the DTB

- At boot, the low region (CM5 0x4000_0000..0xA000_0000) and the GB3 arena budget (0xC000_0000..0x1_0000_0000)
  are each checked:
  - inside one `/memory` range;
  - disjoint from every `/reserved-memory` entry;
  - disjoint from the kernel image, the frame pool and the BootInfo pages.
- If not, the region is not published ("model region does not fit: <range>").
- `[P-mem-discover]` prints every `/memory` range and every `/reserved-memory` entry, so the 4092 vs 4096 MiB
  gap is logged with its address.

### Answers that change the design

- **Q2, 64 KiB chunks on the model route only.** The same owner session, HQMGMT1 envelope, CSRF and per-session
  seq. The body cap is checked from the request header **before** any buffer is touched.
  - The receive buffer is one static 64 KiB `.bss` buffer, used only by that route and only while a model upload
    is in flight. It is not heap, so the MC/HTTP heap budget and the M9 memory-pressure signal are unchanged.
  - The `.bss` does not count toward the HBoot payload (the `ap-size-gate` measures the flat binary).
- **Q3, a faster eMMC bus:** a separate ADR 0067 proposal after the soak (provenance record, no GPL-2
  transcription). It does not block phase 1.
