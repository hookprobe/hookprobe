# The Conductor signer on the CM5, and the evidence-log mount defect it found (2026-12-07)

Bench CM5, 2.4 GHz. Never-committing trial images (`bench-nocommit`: the image reboots to the previous slot where a
healthy trial would commit). Serial logs: `~/heqk-metal-logs/20261207-apengine/serial-cond{1,1b,3}.txt` on fortress.
Features on top of the bench AP line: `condmetal` (runs 1, 2), `condreset` (run 3); `ari` left out for size (with the
full shipping line the image is 5,259,000 B, over HBoot's 5,242,880 B).

| run | image | result |
|---|---|---|
| 1 | `condmetal`, old mount | `[COND-METAL] PASS`: tier 6 with no local key refused (2, NotPaired); with the key stated signed, the capability verifies under the delegation key; counter 0 -> 1, epoch 1; refused again after the key is withdrawn; evidence-log lock refused 0 entries; 72 ms. Ledger before: `chain=ok entries=0`. |
| 2 | same image, next trial | `[cond-ledger] chain=truncated (committed entries removed)`, sign refused `0x1b`. |
| 3 | `condreset` + the mount fix | `[COND-RESET] PASS` (0 ledger records left in the ring, six sectors zeroed and read back); `chain=ok entries=0`; `[COND-METAL] PASS` counter 0 -> 1; ledger `chain=ok entries=2 window=1..2 tokens_left=63/64`; `reboot view PASS`: a fresh mount from the disk finds (next_seq, records) (162, 162), the same as the mounted ring, and the ledger's boot check run again reads 2 entries, chain ok. |

## The defect (mine)

`EvLog::open` mounted the ring with the evidence key only. The ledger's records (type 7) are sealed under the ledger's
own key, so the mount dropped them and put the head below them: between run 1 and run 2 the two ledger records were
lost and the next detection record was written over the first of them. The ledger then reported what it must: an
anchor that names entries the ring no longer holds, nothing signed. No detection record was lost (158 -> 159 -> 160
records, 342 -> 344 detections across the runs).

I set `CM5_LEDGER_WIRED` with one of its two stated preconditions (the lock) and not the other (the ring keeps the
records across a mount). The QEMU ledger gates did not see it: they mount the ring through the ledger's own path.

## The fix

`LogStore::mount_sealed_shared`: a record of the one type a second writer owns authenticates under that writer's key
at mount. `EvLog::open` uses it for type 7 in every image, shipping included (the mount is shared code; a shipping
image has no type-7 records, so nothing changes for it today). `[P-evlog]` has a case for it: a ledger record
survives a mount and keeps the head above it; a record under another key, or another type under the ledger's key, is
dropped.

## What this does not show

- No two-boot proof on the device with this fix: the committed slot runs main without it, so main's mount drops the
  two records of run 3 again (the boot after run 3 reads 160 records). The bench ledger is broken again until main
  carries the fix and the bench state is reset once more. The "reboot view" row is one boot: the same scan the boot
  runs, on the disk as written.
- One signature per run. No job, no dispatcher, no worker involved: the signer is called from the AP loop once.
- `condreset` erases this bench's ledger records and zeroes its counter, epoch and anchor. Operator-approved for the
  bench (2026-12-07). It is forbidden in a shipping image.

## Addendum, the same evening: the second boot, and a reader defect it exposed

Main with the mount fix (e3710ef0c) was committed on the bench (`COMMITTED slot a`), then two never-committing
trials. Logs: `serial-m2117.txt`, `serial-cond4r.txt`, `serial-cond4m.txt`.

| run | image | result |
|---|---|---|
| 4 | `condreset` | `[COND-RESET] PASS`: one stale ledger record (ring seq 161, left by run 3) erased, six sectors zeroed; signed, counter 0 -> 1; ledger `chain=ok entries=2`. |
| | main, cold boot after it | 164 records in the ring: the two ledger records are kept by main's mount. |
| 5 | `condmetal`, no reset | at first use `[cond-ledger] chain=ok entries=2 window=1..2 tokens_left=63/64`: the chain written in run 4 read back after two reboots; signed again, counter 1 -> 2, 71 ms; ledger `entries=3`, tokens 62/64; `reboot view PASS`. |

So the second boot holds: the counter, the anchor and the ledger's records survive reboots through the committed
image, and the next signature continues the chain.

**The reader defect (older than this work, fixed in this PR).** After run 4 erased one slot, the boot line showed
345 detections where 346 were on disk. `LogStore::for_each` / `for_each_sealed` started at `next_seq - count`;
when the mount drops a record (torn, tampered, erased) `count` is one less than the window, so the reader skipped the
OLDEST record instead. Nothing was lost on disk. The readers now walk the whole live window (`next_seq - nslots`),
and `[P-evlog]`'s tamper case checks that the oldest record is still delivered. Run 4's `reboot view FAIL` was my
check comparing record counts across that erase; it now compares the head.

Not shown: this reader fix on the device (the bench's ring still has the hole at seq 161, so the first boot of an
image with the fix should read one detection more).
