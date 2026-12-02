<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Runbook: add the model volume (p3) to the bench CM5's eMMC (attended, one time)

**Design:** `docs/design/heqk-model-from-emmc-2026-11-30.md` (C1). **Tool:** `tools/flash/add-model-volume.py`.
**Who:** the operator, at the bench (Red). The kernel session bundles it with the next USB batch, with nothing
else that could change p1/p2.
**What changes:** LBA 0 gets one 16-byte entry (p3, type `0xDB`), and p3's first 64 sectors get two copies of an
empty manifest. Nothing else is written: not p1 (the boot FAT and the A/B images), not p2 (the DataVolume, owner
journal and store), not the keystore window, not RPMB or the boot partitions. No owner re-enrolment is needed.

## Why not the flash stub

The ADR 0070 flash stub writes a whole signed disk image from LBA 0. That would replace p1 and p2, including the
owner's DataVolume. This step needs a targeted write, so it uses rpiboot mass-storage, the path already used to
place the DTB on p1.

## Steps

1. **Mass storage.**
   - Put the CM5 into rpiboot and start the mass-storage gadget, as for the DTB placement.
   - The relay steps are typed **exactly as the operator dictates them**: plain `tools/diagnostics/cm5-relay.py`
     commands, one at a time. Never the `rpiboot` subcommand on one's own initiative.
   - The eMMC appears on the bench host as a block device.
2. **Identify the device. Never guess.**
   ```
   lsblk -o NAME,SIZE,MODEL,SERIAL,TYPE,MOUNTPOINTS
   ```
   - Expect a disk of 122,142,720 sectors (59,640 MiB), with partitions 1 (FAT32, 64 MiB) and 2.
   - Unmount anything the host auto-mounted (`umount /dev/sdX1`). The tool refuses if any partition of the device
     is mounted, if the path is a partition rather than the whole disk, or if the size is not the bench eMMC's.
3. **The bench gate model (phase 1 only).**
   - Use the `model.container` from the **`smpengine`** build's OUT_DIR. It carries HNX target `CM5_A76`; a QEMU
     build's container carries `QEMU_VIRT` and would be refused on the CM5.
   - It is signed with the build host's test key, which only the bench `smpengine` build accepts.
   - Record its sha256.
4. **Dry run** (writes nothing). Record its output:
   ```
   sudo python3 -I tools/flash/add-model-volume.py /dev/sdX
   ```
   It prints:
   - the four MBR entries;
   - the plan: p3's slot and LBA. With the factory 512 MiB layout that is LBA 2,097,152, for 8,388,672 sectors;
   - the **BEFORE** sha256 of every sector before p3 except LBA 0. The host's cache is dropped first.

   It refuses if:
   - there is no MBR;
   - p1 (`0x0C`) or p2 (`0xDA`) is missing;
   - a p3 already exists;
   - no entry slot is free;
   - p3 does not fit the device.
5. **Write.** Only if the dry run's plan is as expected:
   ```
   sudo python3 -I tools/flash/add-model-volume.py /dev/sdX --write --confirm /dev/sdX --model <smpengine OUT_DIR>/model.container
   ```
   - It writes the model into half A, then p3's manifest (half A active, generation 1, the length), then the MBR
     last. Each write is followed by fsync and a dropped host cache.
   - It reads back, with the cache dropped:
     - LBA 0 changed only inside the p3 entry;
     - the manifest copies;
     - the model;
     - the sha256 of everything before p3, which must equal BEFORE.
   - It prints the exact `--verify` command for the next step.
6. **Re-enumerate, then verify. This step's PASS is the evidence.**
   - Stop the mass-storage gadget, then start it again with the operator's relay steps, so the host forgets the
     device.
   - Then run:
     ```
     sudo python3 -I tools/flash/add-model-volume.py /dev/sdX --verify --expect-p3 <LBA> --expect-hash <BEFORE hash> --expect-model-hash <model sha256>
     ```
   - It is read-only and drops the cache. It checks:
     - exactly one p3, at the expected LBA;
     - both manifest copies equal, with half A active at generation 1;
     - the model's sha256;
     - p1 and p2 still present;
     - the sha256 of every sector before p3 equal to BEFORE.
7. **Record** in the batch's evidence:
   - the dry-run and write outputs;
   - `sudo sfdisk --dump /dev/sdX` before and after (p1 and p2 lines identical, one new `type=db` line);
   - the `PASS (verify, cache dropped)` line.
8. **Release and boot.** `sync`, stop the gadget, and return the CM5 to its normal boot with the operator's relay
   steps. The running image is unchanged.
   - The first boot must show the usual `[HBoot-AB]` commit.
   - A kernel without the model loader ignores p3.

## Rollback

- To remove p3, clear its MBR entry (16 zero bytes at offset 446 + 16·slot). p3's contents are irrelevant to every
  other partition.
- The tool does not do this automatically: removal is a deliberate operator step.

## The manifest the kernel reads (`HQMVOL1`)

Two identical copies, at p3 sectors 0 and 1. Little-endian fields:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `HQMVOL1\0` |
| 8 | 4 | version (1) |
| 12 | 4 | active half: 0 none, 1 A, 2 B |
| 16 | 8 | generation of the active half (anti-rollback) |
| 24 | 8 | half size in sectors (4,194,304 = 2 GiB) |
| 32 | 8 | first half's offset in p3, in sectors (64) |
| 40 | 8 | the active container's length in bytes (0 when no half is active) |

The kernel trusts no field of it for integrity. An active half is used only after its own hybrid signature
(`HQ-model-v1`, vendor root) and HNX Merkle segments verify (design note (c), C2). The manifest only says which
half to try.

## Host test

The tool was checked on sparse image files (`--size-ok`) with the factory layout:
- **512 MiB layout:** p3 at LBA 2,097,152; the hash is unchanged and only the entry changed.
- **Larger p2:** p3 moves to LBA 4,194,304.
- **A 4 GiB device:** refused, because p3 does not fit.
- **A second run:** refused, because p3 already exists.
- **`--write` without `--confirm`:** refused.
- **`--model` with the gate container:** written to half A and read back. `--verify` passes with the right hashes,
  and refuses a wrong model hash, or a missing one on a card that holds a model.
- **The device checks:** a non-bench size is refused without `--size-ok`, and a path that is neither a block device
  nor an image file is refused. The partition-path and mounted-partition refusals read `/sys/class/block` and
  `/proc/self/mounts`.

## With a `modelup` kernel (P4 phase 2, bench)

A kernel built with the bench feature `modelup` loads only a **signed** package from p3: the half starts with a
16-sector `HQMSIG1` block, and the container follows it (design note, "Phase 2 as built").

- **First write over rpiboot (this runbook).** Sign the gate container first, then pass the package to `--model`:
  ```
  os/build/heqk-sign/target/release/heqk-sign model <keydir> <smpengine OUT_DIR>/model.container model.hqm --gen 1
  os/build/heqk-sign/target/release/heqk-sign model-verify <keydir> model.hqm
  sudo python3 -I tools/flash/add-model-volume.py /dev/sdX --write --confirm /dev/sdX --model model.hqm
  ```
  - The tool writes the whole package into half A. The manifest records the **container's** length.
  - The printed model hash, and the one `--verify` checks, are the container's sha256.
  - A bare container keeps working exactly as before, for a kernel without `modelup`.
- **Every later model goes over the upload path, not this runbook.** Use `POST /api/upload/model-begin` →
  `model-chunk` (≤ 64 KiB each) → `model-finish` → `model-activate`. Activate needs an owner-signed HQMGMT1
  envelope with arg `0xfd`. The upload writes only the inactive half and flips the manifest, and the new model loads
  at the next boot.
- **ModelFloor rises only after that boot.** A generation below it is refused at begin, at finish and at boot.
