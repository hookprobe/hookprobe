# `wifi-lend`: forced server faults under load, and Gate-R (M3.5f, 2026-12-06)

Image: main d7bcc6ec2 + this change, shipping flavour without `neuro` (size) plus `wifi-lend`, `soctemp`,
`wifi-inject` and `apsepdiag`, sha256 `3d30dc43164d86a2…`, 5,203,392 B, by OTA (`[ID] image=lendfault`). Rows:
`20261206-m35f-lend-fault-rows.txt`. Full logs on fortress: `~/heqk-metal-logs/20261206-m35f-lend-fault/` and
`~/heqk-metal-logs/20261206-m35f-gate-r-lend/`.

These are the two rows the M3.5e note listed as not shown.

## Forced faults of the Wi-Fi server during a full download

One 1 s SPIN job is kept on the server's core the whole time (as in M3.5e). Each fault was injected about 12 s
into a download, with 800 pings at 50 ms to the AP running across it.

| Fault | Server afterwards | Throughput over the fault | Ping across it | Throughput after |
|---|---|---|---|---|
| bus-fault (exception in the server) | same core, incarnation 2 | 101.9 Mbps | 800/800, max 262 ms | 104.3 Mbps |
| cmd53-stall (the server stops beating) | same core, incarnation 3, controller recovered | 102.8 Mbps | 800/800, max 189 ms | 104.1 Mbps |
| bus-fault again | same core, incarnation 4 | 104.8 Mbps | 800/800, max 63 ms | 106.5 Mbps |

After all three: `running=true`, TX failures 0, RX errors 0, no panic, no fall back to the in-kernel bus. The
floor of the throughput check is 96 Mbps; all six runs passed it.

The job on that core: a server fault parks the core, and the job that was running or queued there is gone with
it. `[WIFI-LEND] lost with a server fault=` counted 1, 2, 3, and after each restart the next jobs ran at the full
idle figure (374.67 M iterations in 1 s).

## The defect these rows found

Before this change the bench loop waited for the answer of a job that had died with the core, and gave no further
job for the rest of the uptime. `lend_step` now remembers at which incarnation of the server a job was given; when
the server is not running, or its incarnation has moved on, the job counts as lost and the next one is given. This
is bench code only (`wifi-lend`); the same rule is what a real job owner on core 0 needs (see below).

## Gate-R with the feature

Same image, right after the fault rows (so on a server in its fourth incarnation): **31 of 31 heqk-owned rows
proven**, 0 failed, 0 missing (6 of them on the LAN side: F1, F5, F8, F9, F10, L3; L5 and L6 are off-device as
always). The scan diagnostics row passed as well.

## What this does not show

- An engine helper on the lent core. The Conductor answered the open question in #2021: when a helper's core is
  gone inside a piece, core 0 first gets every other helper out of `engine_help`, then sets the word at offset 24
  of the mate page; the lead gives the job up with `REFUSED | HELPER` and the job is run again. That is the next
  change on the kernel side.
- One run per fault kind (two for bus-fault). The 262 ms worst ping is one sample.
- The image with `neuro` is still about 11 KB over the 5 MiB HBoot limit with these features.
