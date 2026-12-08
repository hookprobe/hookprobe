# The device node's replay record survives a reboot — `apjoin` on the CM5, 2026-12-08

**Change:** the `apjoin` node's replay record (`conductor_worker::Worker`'s capability high-water and revocation
epoch, ADR 0069 records) moves from RAM (`p0node::RamDev`) to the DataVolume's `P0Replay` region
(`p0node::EmmcReplay`). It uses an eMMC handle of its own, registers the DataVolume, arms Gate 2 over the region's
four sectors only, and bounds every LBA to the region. No region, or a refused window: the node does not start (no job).

**Run:** the same `apjoin` image (shipping line without `neuro`/`ari`, plus `apjoin`; 5,144,896 B; never commits)
installed twice by OTA, back to back.

| Boot | Replay record at boot | After the job | Job |
|---|---|---|---|
| 1 | `P0Replay` at eMMC LBA 141328..141332, high-water **0**, epoch 0 | high-water **16** (raised and written), re-read ok | `[AP-JOIN] PASS`, `Finished (4, 4, 0, 0)` (no model: aborted, as designed) |
| 2 | same region, high-water **16**, epoch **1** | high-water **18** | `[AP-JOIN] PASS`, same end |

The second boot read what the first one wrote: both the high-water mark and the revocation epoch the first job
announced. A capability the first boot accepted is refused by the second. After each trial the device returned to
the committed image (`[OTA] this boot: Cold`).

Logs: `~/heqk-metal-logs/20261208-p0replay/` on the bench host.
