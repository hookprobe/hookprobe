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

## Track M4: flow sharding of the packet path (ADR 0060, E10), for wired 1 Gbps

| Step | Change | Gate | Metal row |
|---|---|---|---|
| M4.1 | Flow hash → shard: each flow is owned by one core (single writer per flow, no locks); the NAT table split per shard (ADR 0060 keys) | NAT/IDS verdict parity, 1 vs 2 vs 3 shards, on the detbench corpus | — |
| M4.2 | GEM RX distribution: software steering from core 0 at first (the GEM has one RX queue on RP1), shard rings to the workers | ordering per flow kept | wired NAT+IDS Mbps, 1 vs 3 shards |
| M4.3 | Gate-R on sharded traffic | 33 rows | Gate-R 31/31 |

Only after M2.1. The Wi-Fi AP does not need M4 (Wi-Fi saturates first). It is for a wired 1 Gbps product or eth1 LAN.

## Order

1. In flight, operator decisions of 2026-12-04: ship `gem-async-tx`, the eMMC 8-bit HS52 ladder in main, KR-5.
2. M1.1 → M1.2 → M1.3 → M1.4 (the biggest gain, on KR-5's ground), then M1.5 when ftM arrives.
3. M3.1 → M3.4 in parallel with M1 where the bench allows. Bench rows run one at a time, in a single runner.
4. M2.1 → M2.4.
5. M4.

Every step: QEMU gate first, then g0/g1 locally (provenance, shipping_guard, clippy ratchet), metal rows by OTA with
HBoot fallback, and evidence under `docs/design/metal-evidence/`.
