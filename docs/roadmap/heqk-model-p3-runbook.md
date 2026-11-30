<!-- SPDX-License-Identifier: AGPL-3.0-only -->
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

1. **Mass storage.** Put the CM5 into rpiboot and start the mass-storage gadget, with the relay sequence the
   operator dictates (`tools/diagnostics/cm5-relay.py ... rpiboot`, one runner at a time), as for the DTB
   placement. The eMMC appears on the bench host as a block device.
2. **Identify the device. Never guess.**
   ```
   lsblk -o NAME,SIZE,MODEL,SERIAL,TYPE
   ```
   - The bench eMMC is 122,142,720 sectors (59,640 MiB).
   - Expect a disk of that size with partitions 1 (FAT32, 64 MiB) and 2.
   - Unmount any auto-mounted partition (`umount /dev/sdX1`). Do not mount anything.
3. **Dry run** (writes nothing). Record its output:
   ```
   sudo python3 -I tools/flash/add-model-volume.py /dev/sdX
   ```
   It prints:
   - the four MBR entries;
   - the plan: p3's entry slot and LBA. With the factory's 512 MiB layout that is LBA 2,097,152, for
     8,388,672 sectors (64 manifest sectors + 2 halves × 2 GiB);
   - the **BEFORE** sha256 of every sector before p3 except LBA 0.

   It refuses if:
   - there is no MBR;
   - p1 (`0x0C`) or p2 (`0xDA`) is missing;
   - a p3 already exists;
   - no entry slot is free;
   - p3 does not fit the device.
4. **Write.** Only if the dry run's plan is as expected:
   ```
   sudo python3 -I tools/flash/add-model-volume.py /dev/sdX --write --confirm /dev/sdX
   ```
   - It writes p3's 64 manifest sectors, then the MBR last, with fsync after each.
   - It then reads back and checks:
     - **LBA 0** equals the new MBR and differs from the old one **only inside the p3 entry**;
     - the **manifest sectors** read back as written;
     - the **AFTER** sha256 of every sector before p3 equals the BEFORE value.
   - Any mismatch prints `REFUSED ... CHECK THE CARD` and stops.
5. **Record** in the batch's evidence:
   - both hashes (they must be equal);
   - `sudo sfdisk --dump /dev/sdX` before and after (p1 and p2 lines identical, one new `type=db` line);
   - the `PASS:` line.
6. **Release and boot.** `sync`, stop the mass-storage gadget, and return the CM5 to its normal boot with the
   operator's relay sequence. The running image is unchanged.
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

The kernel trusts no field of it for integrity. An active half is used only after its own hybrid signature
(`HQ-model-v1`, vendor root) and HNX Merkle segments verify (design note (c), C2). The manifest only says which
half to try.

## Host test

The tool was checked on sparse image files with the factory layout:
- **512 MiB layout:** p3 at LBA 2,097,152; the hash is unchanged and only the entry changed.
- **Larger p2:** p3 moves to LBA 4,194,304.
- **A 4 GiB device:** refused, because p3 does not fit.
- **A second run:** refused, because p3 already exists.
- **`--write` without `--confirm`:** refused.
