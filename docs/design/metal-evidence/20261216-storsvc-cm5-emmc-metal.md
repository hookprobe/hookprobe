# 2026-12-16: the storage service on the CM5, its volume on eMMC (metal)

Bench feature `storsvc` on the shipping line (operator 2026-12-16: the CM5's storage volume is an eMMC partition after
p3; on the bench eMMC it replaces the second model volume in MBR entry 4). Excluded day (doc 100, written before).

## The volume (rpiboot, `tools/flash/add-storage-volume.py --replace-model2 --write`)

- MBR entry 4: type 0xDC → 0xDD, same start (LBA 12582912) and size (8388672 sectors); label id `0x3c08def931e53d59`,
  first sector 8, 1048583 blocks; sectors 1..32776 zeroed and read back.
- sha256 of LBA 1..12582912 (p1, p2, keystore window, p3, gaps) unchanged by the write:
  `b91b40ef7ec14131aeb7c9440f6900006abda569c87ec02391e410991c702ba1` before and after (cache dropped).

## First image: refused, fixed

Image `storcm5-f68a56ce`: `[STORSVC] EL0 storage service FAILED to load (ELF parse)`, 0 of 7 gates. el0-stor was
linked at its QEMU base. Fixed by linking it at its CM5 block (`link-cm5.ld`, 0x1_4060_0000). The volume was untouched.

## Second image `storcm5-14ab4b71c` (payload 3,009,568 B), three boots, IN1 power cut between them

| Boot | `[P-stor-emmc]` | `[P-stor-cm5]` |
|---|---|---|
| 1 | written: formatted, two blocks committed as generation 2 (49 writes, 4 flushes confirmed), a third left uncommitted | PASS 7/7 |
| 2 | PASS: opens at generation 2 with both blocks, the uncommitted block absent; a further commit is generation 3 (2 flushes) | PASS 7/7 |
| 3 | already proven (generation 3) | PASS 7/7 |

7/7 = svc, engine, reclaim, v6, seed, hsp on RAM volumes, emmc on the eMMC volume; el0-stor at 0x140600000.
HBoot-AB PASS on every boot. Then lensmain restored by USB (both slots `d7efd415…`), HBoot-AB PASS.

## The later `--verify`: not a valid check here

The read-only `--verify` after the boots was first refused by a tool bug (it required the engine's blocks to be zero
after the engine had used them; fixed in #2560). Run again at the next rpiboot session (18:29Z), its hash of LBA
1..12582912 differed (`b0cef519…`), as it must: that range holds the boot FAT, whose slot files were rewritten
three times since (storcm5, walk1, lensmain), and p2, which every boot writes. The check is meaningful only
straight after the write, before any slot write or boot; the write's own cache-dropped read-back (above) is the
proof. p3 is intact: the model's signature and every Merkle segment verified on the walk1 boot (`[P-model-emmc]
PASS`, gen 4).

## Consequence for other bench images

An image built before this change counts a 0xDD entry after p3 as a fixed entry and refuses p3. Bench model rows on
this eMMC need images from this change or later. Shipping uses no model volume: unaffected.
