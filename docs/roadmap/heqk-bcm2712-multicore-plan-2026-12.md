<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# heqk on the BCM2712: using all four Cortex-A76 cores (plan, 2026-12-04)

**Operator, 2026-12-04:** "take on and improve all points 1 to 4, so that we get the best efficiency from this
SoC". Owner: kernel architect. Tracker: #1815.

## Where the cores stand today

| | Core 0 | Core 1 | Core 2 | Core 3 |
|---|---|---|---|---|
| Shipping AP image | everything: packet path, NAT/IDS, Wi-Fi server, MC/TLS, model executive | parked (never started) | parked | parked |
| Bench SMP images | kernel + I/O + executive | fault-containment probe at boot, idle after | engine worker | engine worker (KR-5 helper) |

Measured facts this plan starts from:
- Model job (explainer, ctx 4096): 225 s on one core (#1921), 140.1 s on two (KR-5, #1947). Answer phase 158 ms/token
  on two cores, which is memory-bandwidth bound.
- AP: Wi-Fi SDIO is 4-bit High-Speed at 50 MHz (200 Mbit/s raw), every transfer PIO, block-mode TX off. el0-wifi
  uses up to 610 ms of CPU per second at 96 Mbps. When idle it spends 133 CMD52 status polls per 19 CMD53.
- Worker page tables are fixed once the first worker starts (`WORKERS_STARTED`), because no remapping protocol is
  proven. Roles are therefore static.

## Track M1: model jobs on every free core, plus parallel model verification

| Step | Change | Gate (QEMU) | Metal row |
|---|---|---|---|
| M1.1 | Core 1 joins the worker pool after its containment check at boot (it keeps the S0a proof, then runs the S1 executive) | `[P-smp-boot]` unchanged + core 1 serves jobs | `[P-smp-worker]` on 3 workers |
| M1.2 | Dynamic helper group: the lead takes 0–2 idle workers as helpers at each pass start and releases them at the pass boundary when other work is queued. N-way row split (Conductor `Mate` generalised; their engine already tolerates an absent or stalled helper, #1944) | answers byte-identical with 0, 1, 2 helpers and with helpers withdrawn mid-job | `[P-model-pair]` → `[P-model-group]`: target ≤ 110 s (from 140.1 s), same 586 B |
| M1.3 | Safe hand-over between jobs: unmap the previous job's stack and arena, switch tables (own ASID), TLB invalidate by ASID, zero its scratch. This replaces "tables fixed at start" for the pool, and makes KR-5's sharing per job, not permanent | a job after another job reads no byte of it (canary); ASID reuse test | separation rows on 3 workers |
| M1.4 | Parallel model verification at load: the 2 MiB Merkle leaves (551 for ftFg) hashed on all free cores, root compared on core 0 | equal root, tampered leaf refused, on 1 and 3 cores | verify time from p3, target ≥ 3× faster |
| M1.5 | KR-6 (two resident models, one arena): two identity-mapped windows (0x4000_0000 and 0xB020_0000, 1,104 MiB each, the second above the engine image's addresses) with the one ctx-4096 arena between them; the second model comes from a second model volume (MBR type 0xDC); the engine wrapper holds two model slots and binds `ENGINE_INVESTIGATE` to the second by its signed `model_id` | `[P-model-two]` (QEMU half: two signed gate models on one worker) | `[P-model-two]` (ftFg + ftM, bench `modeltwo`) |

Dependency on hookprobes: confirm that more than one helper (N-way row split) is supported, not only the pair.

## Track M2: SMP in the shipping AP image, with core 0 offloaded

| Step | Change | Gate | Metal row |
|---|---|---|---|
| M2.1 | Shipping flavour with `smp` (KR-2 PR-4): workers started on the AP image; the size gate (88,744 B headroom today) and the 15 s confirm budget re-measured | shipping_guard + ap-size-gate + validate | AP commit + Gate-R 31/31 with workers up |
| M2.2 | Handshake offload: WPA3 SAE (pwe/commit) and MC TLS handshakes run as worker jobs; core 0 keeps the state machines and only waits on a ring, never on the maths | equal results to the in-line path (SAE test vectors, TLS transcript) | packet-loop max gap during a 10-client SAE burst: target < 2 ms |
| M2.3 | Background jobs off core 0: OTA image hashing, rule-pack compile/verify, evidence sealing batches | equal outputs | loop gap during an OTA upload |
| M2.4 | Thermal budget (ADR 0067 X5) before more cores run flat out: SoC temperature from the mailbox, worker count capped above a watermark | mocked sensor | 1 h enclosure run: temperature and Mbps logged |

Operator items: the shipping-features change (M2.1) and the enclosure run (M2.4).

M2.1 status 2026-12-04: feature `smp` (bench until the shipping change), `[SMP] PASS cores=4` on the CM5 with no
throughput cost and 55,840 B of payload headroom left; evidence `docs/design/metal-evidence/20261204-m21-smp-ap-metal.md`.
Gate-R 31/31 with the workers up and a 1 h run (721 of 721 beats, 93.3 to 98.7 Mbps) are in the same evidence note.
The shipping change is the operator's.

M2.4 status 2026-12-05: step a behind bench feature `soctemp`. The mailbox route is closed (the tag needs an HBoot
allow-list entry and OTA refuses a changed boot loader), so the kernel reads the sensor itself
(`avs-monitor@7d542000`). CM5: 53 of 53 readings valid, 42.4 to 45.7 C on the open bench, no throughput cost
(`docs/design/metal-evidence/20261205-m24-soctemp-metal.md`). `hal::thermal::Budget` (shed one worker core at 80 C,
give one back at 72 C) is host-tested. Step b (same day): an engine job starts only the helpers the budget allows,
never fewer than its lead core; walked on the CM5 with a faked 84.8 C reading (three cores -> two -> one, every
answer the same bytes). Open: the enclosure run (the operator's). Step c (2026-12-07, bench `shedmid`): helpers
are taken away and given back in the middle of a job (`model_helpers_follow`); on the CM5 with a faked 85 C reading
both helpers stopped within 2 s, the lead finished alone and then with them again, golden answer
(`docs/design/metal-evidence/20261207-m24c-shed-midjob-metal.md`). It is called from a shipping wait loop once the
job dispatcher exists (KR-5).

M2.4 step d, 2026-12-07 (`docs/design/metal-evidence/20261207-m24d-heat-metal.md`, bench `heatrow`): 12 minutes of
back-to-back explainer jobs on three cores, real sensor, open board. 52 C at the start, peak 64.4 C, still rising by
about 0.5 C a minute at the end; no shed, 30 of 30 jobs golden, job time within 13 ms. Not a steady state and not
the enclosure: the operator's enclosure run still decides the limits.

M2.4 idle, 2026-12-06: the worker cores' 1 kHz idle tick costs nothing measurable (43.5 C at 1,000 and at 10 wakes
a second). Core 0 was the cost: the AP loop's `wfe` returned at once on every pass (the exception return from the
Wi-Fi server's excursion leaves the event register set), so core 0 was 100 % busy at idle. Bench feature `idle-deep`
waits for real after a quiet streak: core 0 waits 91 % of the idle time, SoC about 2 C cooler on the open bench,
throughput level (`docs/design/metal-evidence/20261206-m24-idle-deep-metal.md`). Shipping it is the operator's change.

M2.0 (found while measuring for M2.2, 2026-12-05): core 0's longest stall was not a handshake but the console. The
5 s status block (5.1 KB at 115200 baud) held the loop for about 446 ms. Feature `conring` defers it through a ring:
longest iteration 444 ms -> 2.2 ms (median), 95 -> 110 Mbps, ping 46 -> 26 ms
(`docs/design/metal-evidence/20261205-conring-metal.md`). Measured SAE cost is 4.6 ms per join, so M2.2's handshake
offload is worth far less than this was; re-rank it after the event-line follow-up.

## Track M3: the Wi-Fi SDIO bus (ADR 0067 E1b), the AP's real throughput limit

| Step | Change | Gate | Metal row |
|---|---|---|---|
| M3.1 | Measure first: the real SDIO SDCLK (timed CMD53, as the eMMC ladder does; the eMMC host's base clock was 2× the firmware figure) and the per-frame split between CMD52 polls, PIO copy and bus wait | — | `[SDIO-BUS]` breakdown at the 96 Mbps load |
| M3.2 | Fewer CMD52s: interrupt status in one F1 CMD53 per poll, and the in-band DAT1 interrupt in place of CMD52 polling when idle | sdio host tests | CMD52 per frame down ≥ 5× |
| M3.3 | Block-mode TX (CMD53 multi-block for frames > 512 B; now refused) | `hal::sdio` tests (TX split/merge) | el0-wifi µs per frame |
| M3.4 | ADMA2 DMA for CMD53 data, through the NC alias, as the GEM rings do: the CPU stops copying words through the FIFO | descriptor tests | el0-wifi CPU at 96 Mbps: target ≤ 25 % of a core (from 61 %); Mbps median ≥ today |
| M3.5 | With M2: el0-wifi on its own core | — | Mbps median and p95 |

### M3.4 and M3.5 re-ranked (2026-12-05): M3.5 first, M3.4 needs a decision

State after M2.1 and `conring` shipped (#1986): under the 96 Mbps load core 0 is 100 % busy (tx 27 %, wan_drain
24-41 %, ap_poll 43-57 %, wfe 0 %), and about 61 % of a core is spent inside el0-wifi excursions (M3.1).

**M3.4 decision (operator, 2026-12-07, ADR 0065 D8 option (a)): DMA is not built; the driver stays polled PIO.**

**M3.4 (DMA) is not built as written.** ADR 0065 rests on "polled PIO, no host DMA": the Wi-Fi server holds one
4 KiB register page and can reach nothing else. The CM5 has no IOMMU, and stage-2 bounds the CPU, not a bus-master
device. A server that programs ADMA2 descriptors tells the controller which physical addresses to write, so one
wrong descriptor writes anywhere in RAM, the kernel included. The CPU saved does not pay for that. Two things follow:

- **Read on metal (2026-12-06, from the boot line `[EL0-WIFI] step 4a bus probe`, every boot):** capabilities
  `0x15eac832 / 0x8000a577`, host version `0x1002` (SDHCI 3.0). Bit 19 (ADMA2), bit 22 (SDMA) and bit 28 (64-bit
  addresses) are set; base clock 200 MHz; SDR50, SDR104 and DDR50 reported. So the controller can master the bus,
  and the consequence below holds: with the register page it already has, a hostile Wi-Fi server could program a
  DMA transfer to any physical address. The kernel can see it afterwards (the DMA-enable bit of the transfer mode,
  the DMA select of host control 1) but cannot prevent it without trapping every register access. ADR 0065
  contains a faulty server, not a hostile one; the ADR should say so (the operator's amendment).
- **The question that was open:** whether the SDIO2 controller's capability register reports ADMA2 / SDMA.
  If it does, a hostile server could switch DMA on today with the page it already holds; ADR 0065 then contains a
  faulty server but not a hostile one, and the ADR should say so. This is a statement about the existing design,
  not a new defect of this plan.
- **Decision for the operator, after that reading:** accept DMA from EL0 with that limit stated (amend ADR 0065),
  or keep PIO for good. Recommended: keep PIO, do M3.5.

**M3.5 moves the same CPU off core 0 without DMA.** The server stays an EL0 task with the same mappings; only the
core changes.

| Step | Change | Gate |
|---|---|---|
| M3.5a | `hal::el0ring` safe for two cores: one producer and one consumer at the same time (slot first, index after, with the ordering Arm needs); every value from the other side still re-checked | host tests with two threads; the ring fuzz target |
| M3.5b | A worker core hosts an EL0 task: private tables that hold the task's window only, entry at EL0, any exception from it (fault or svc) parks the core and is reported; core 0 restarts it. No kernel code runs on the worker (ADR 0060 W1 kept) | QEMU `[P-smp-el0]`: a test task runs, faults, is restarted |
| M3.5c | el0-wifi "stream" mode: a loop of `read_frames` into the RX ring and `write_frames` from the TX ring, control calls through one request slot in the control page, idle wait on the timer event stream (no interrupt path) | QEMU with the fake device: frames both ways, a control call between bursts, a server fault mid-stream then restart |
| M3.5d | CM5 behind feature `wifi-core` (bench): core 0's `ap_tx` / `ap_poll` become ring produce / consume. Degrade: no worker, or the stream does not start, means the synchronous excursions of today | metal: Mbps median and p95, loop max, core 0 busy share, 1 h, Gate-R, a forced server fault under load |

M3.5d status 2026-12-05 (#2004, follow-up #2010): on the CM5 `wifi-core` gives 102.8 / 104.4 / 103.5 Mbps against
102.9 / 101.9 / 105.1 for the baseline in the same session (the link is the limit), core 0's Wi-Fi share of the AP
loop falls from about 84 % to about 5 %, idle ping mdev 1.7 ms against 12.9 ms, and the server core sleeps when idle.
Owed before any shipping discussion: Gate-R with the feature, a forced server fault under load, a 1 h row with the
follow-up build, and the image size (about 11 KB over the 5 MiB HBoot limit together with `neuro`). The engine has
two worker cores, not three, while the feature is on: the operator's trade.

M3.5e status 2026-12-06 (bench feature `wifi-lend`, QEMU gate `[P-el0srv-lend]`): the server's core runs jobs
while the server waits. The server yields with an `svc`; a running job is interrupted every millisecond, and at
once on core 0's doorbell. CM5: throughput and ping as with `wifi-core` alone, no faults; a 1 s SPIN job gets the
whole core with the radio idle and about half of it during a full download
(`docs/design/metal-evidence/20261206-m35e-lend-metal.md`). The 1 h row for `wifi-core` is in the same note (12 of
12 runs, 716 of 716 blocks with the stream running, no faults).

M3.5f status 2026-12-06 (`docs/design/metal-evidence/20261206-m35f-lend-fault-metal.md`): with `wifi-lend`, three
forced server faults during full downloads each recovered on the same core (101.9 to 104.8 Mbps over the fault,
800 of 800 pings, no TX failures); Gate-R 31 of 31 on the same image. A job on that core is lost with a server
fault; the bench loop now counts it and gives the next one. Open: an engine helper on the lent core (the
Conductor's lost-helper word, #2021, is what makes a fault there cost one job run), the image size with `neuro`.

Lost helper, status 2026-12-06 (`docs/design/metal-evidence/20261206-helper-lost-metal.md`, bench `helplost`): the
kernel side of #2021 is in (`model_pair_lost`: other helpers out first, then the word). CM5 `[P-model-lost]`: a
helper killed inside a piece of a three-core job, the lead back with `REFUSED | HELPER` in under 1 ms, the core
recovered, the same job again golden in 93.4 s. Same note: with an answer token cut into two parts at most
(Conductor's `LONE2`, bench) three cores give 136 / 131 ms per answer token instead of 152, the job 3 to 4 s shorter.

Helper on a lent core, status 2026-12-06 (`docs/design/metal-evidence/20261206-lend-helper-metal.md`, bench
`lendhelp`): `[P-model-lend]` puts the second helper on a core that hosts an EL0 task which always yields. The
three-core job costs the same as without the task (80.24 s against 80.25 s cheaper, 93.58 s against 93.63 s
exact), golden answers, the helper interrupted once a millisecond. Left for the Wi-Fi core: the same with the real
server, in the image that has both the access point and an engine job (KR-5 dispatch).

KR-10, status 2026-12-06 (the operator decided to switch the device to the cheaper product): the kernel side is in.
Core 0's loader and the worker engine offer the product bit; a slot keeps the product its verified header names and
every job of that model runs under it; core 0 adds the two-part flag (`op::LONE2`) when two helpers serve. QEMU gate
`[P-model-product]` (failing closed without the offer; since 2026-12-06 evening it compares answers: one tiny
K-quant bundle under two headers gives the exact product's bytes without the bit and the cheaper product's with it).
CM5 half done (`docs/design/metal-evidence/20261206-kr10-product-metal.md`): with the re-signed models on both
volumes the explainer's reference job takes 76.4 s on three cores (93.4 s before) and the investigation job 60.7 s
(75.6 s), golden answers.

Memory bandwidth (Conductor ask, #2011): one worker core reads the model window at 13.5 GiB/s; two and three cores
together reach 10.8 and 11.3 GiB/s. Streaming the weights is bound by the memory, not by the core count.

Open before M3.5d: which worker core (the engine job uses up to three; the Wi-Fi server must not be a helper at
the same time), and the supervision budget (today a budget overrun is seen by the excursion timer; a stream needs
a heartbeat counter that core 0 reads).

**Wi-Fi server placement, direction (operator, 2026-12-07):** `wifi-lend` is the target architecture, subject to
its remaining integration gates; it is not promoted now. The shipping line is unchanged by this: today it carries
neither `wifi-core` nor `wifi-lend` (the server runs on core 0), and both are bench features in the shipping guard.
Gates still owed for `wifi-lend`: the image size with the full shipping line, a 1 h row and Gate-R on the image
that would ship, and the AP-plus-engine rows of the next section. Done already: an engine helper with FP/SIMD on
the lent core (#2028) and the lost-helper recovery (#2024).

### One image for the AP and the engine: blocked on size (2026-12-07)

Every engine measurement so far is on a bench image without the AP, and every AP measurement on an image
without the engine. Putting both in the shipping image needs room that is not there:

- The shipping boot set is 5,213,584 B, 29,296 B under HBoot's 5 MiB limit.
- The engine ELF alone is 320,656 to 337,056 B, before the loader, the model-window code and the verify path.
- The models are not the problem. They are read from the eMMC model volume and never sit in the image.

Two ways to make the room. Both are already decided in principle; neither is proven on the CM5 for this use:

| Route | Frees | State |
|---|---|---|
| ADR 0074 (`kr2`): the engine is a signed workload in the A/B artifact store, verified under the boot trust root and admitted once before the worker cores start | the whole engine: nothing is added to the image | accepted 2026-11-30. Store types and boot admission are merged behind `kr2` with QEMU gates (`[P-artstore]`, `[P-wl-degrade-boot]`). Open: the CM5 boot path does not call the admission yet (only the QEMU boot does), so there is no `[WL-TIMING]` line from metal; and PR-4, where the shipping flavour drops the embedded copies (gap PS-22, after the soak, G46 review, the workload key of gate TC-08) |
| `fwfiles`: the vendor Wi-Fi firmware leaves the image for a pinned file on the boot volume (#1367) | about 610 KB (firmware 609,309 B, CLM, NVRAM) | merged, bench only. Every unit needs one full flash over rpiboot to get the file; batch B1 on metal is not finished; another session's track |

Recommendation: ADR 0074 is the route for the engine. It is the accepted design, it costs the image nothing, and
it gives the engine its own rollback floor. `fwfiles` is worth having for its own reasons but is not needed for
this. Next kernel step: the CM5 row for `kr2` with the AP image (engine admitted from the store, `[WL-TIMING]`
inside HBoot's 15 s trial window, then a model job while the AP serves). Until then the bench feature rows stand
in for the AP-plus-engine measurements.

## Track M4: flow sharding of the packet path (ADR 0060, E10), for wired 1 Gbps

| Step | Change | Gate | Metal row |
|---|---|---|---|
| M4.1 | Flow hash → shard: each flow is owned by one core (single writer per flow, no locks); the NAT table split per shard (ADR 0060 keys) | NAT/IDS verdict parity, 1 vs 2 vs 3 shards, on the detbench corpus | — |
| M4.2 | GEM RX distribution: software steering from core 0 at first (the GEM has one RX queue on RP1), shard rings to the workers | ordering per flow kept | wired NAT+IDS Mbps, 1 vs 3 shards |
| M4.3 | Gate-R on sharded traffic | 33 rows | Gate-R 31/31 |

Only after M2.1. The Wi-Fi AP does not need M4 (Wi-Fi saturates first). It is for a wired 1 Gbps product or eth1 LAN.

**M4 sized, 2026-12-06 (an estimate from rows already measured, not a wired run):** per packet on the CM5, the
detection tiers cost 321 ns (`perf-metal.json`, `ids.mix`), an asynchronous GEM transmit 1,210 ns (E2), the NAT
rewrite is a 22-byte checksum update; the GEM receive is not measured on its own and is taken as no more than the
transmit. That is about 3 us a packet, 5 us with a wide margin. 1 Gbps of full-size frames is 83,000 packets a
second: 25 % to 42 % of ONE core. The RP1 GEM is the board's only 1 Gbps port and has one RX queue. So on this board
one core carries a wired gigabit with room, and sharding flows over three more cores buys nothing for ordinary
traffic. The case it would help is a flood of minimum-size frames (1.49 M packets a second, more than one core at
3 us), where the answer is the cheap early drop the policy already has, not more cores. Recommendation: M4 stays
parked for the CM5; it comes back with a board that has a faster port or several. What would overturn this: a wired
LAN-to-WAN row showing more than ~10 us a packet on core 0 (the bench has no wired LAN traffic source today).

**M4 decision (operator, 2026-12-07): parked on the CM5.** M4.1 to M4.3 stay written above and are not built for
this board. Reopen with a board that has a faster port or several, or if a wired LAN-to-WAN row shows more than
about 10 us a packet on core 0. The sizing above is still an estimate: no wired run exists.

## Order

1. In flight, operator decisions of 2026-12-04: ship `gem-async-tx`, the eMMC 8-bit HS52 ladder in main, KR-5.
2. M1.1 → M1.2 → M1.3 → M1.4 (the biggest gain, on KR-5's ground), then M1.5 when ftM arrives.
3. M3.1 → M3.3 in parallel with M1 where the bench allows; then M3.5 (a to d); M3.4 only after the operator's
   decision above. Bench rows run one at a time, in a single runner.
4. M2.1 → M2.4.
5. M4.

Every step: QEMU gate first, then g0/g1 locally (provenance, shipping_guard, clippy ratchet), metal rows by OTA with
HBoot fallback, and evidence under `docs/design/metal-evidence/`.
