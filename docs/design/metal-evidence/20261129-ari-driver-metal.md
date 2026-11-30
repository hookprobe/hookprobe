# ARI driver on CM5 metal — 2026-11-29

ADR 0073 phases 5–6 on the CM5, run by the heqk session. These are the first metal runs of the ARI driver
(`kernel/src/aridrv.rs`) and its AP-loop arm, with stock firmware 7.45.265 and a Pi 4 WPA3-SAE client. Raw logs
are on the bench host in `~/heqk-metal-logs/20261129-ari-{driver,driver2,combo,config2}/`, one directory per image in
the table below (run 4: `m8.txt`, `m8.ping`).

Each run was triggered by an operator request. The first three used the bench `wifi diag ari` op (#1730), whose
effect is the same as `POST /api/wifi/calibrate`.

## Runs

| # | Image | Case | Result | What it led to |
|---|---|---|---|---|
| 1 | `ari-driver-diag` (#1724 tree) | M1: request on 36/80 | **keep** (below_min_improvement) — correct | — |
| 1 | same | M8: bounce to 44/20, then request | **change → 52/20 (DFS)**, CAC, committed, recover 100 s | own BSS counted as a neighbour, so a scan filter was added; DFS margin `dfs_extra_pct`; console lines; non-DFS radar ignored |
| 1 | same | bounce 52 → 36/80 | a stale DFS watch reported a false "radar" on 36/80 | `ap_move!` now owns the DFS watch (#1726); `Driver::radar` ignores non-DFS channels |
| 2 | `ari-driver2-diag` (main after #1724/#1726) | M8 | **keep** on 44/20, best 0xd034; 36/80 never a candidate | `enumerate_candidates` walked the firmware list 20 MHz-first into 32 slots, so it now goes widest first (Q26) |
| 3 | `ari-combo-diag` (+ widest-first) | M8 | **change → 52/80 (DFS)** by restart; CAC; committed (100 s); client gap 65 s | DFS only in a quiet window: the scheduled trigger with no active client (Q16) |
| 4 | `ari-config2-diag` (#1740 @ e631dd870) | M8 | **change 0xd02c → 0xe02a by restart**: stall 927 ms, one SAE retry, **committed, clients back in 12 s**; longest client gap 12.08 s; readback 0xe02a | — (pass) |

Run 4's console line:

```
[ARI] decision change 0xd02c -> 0xe02a by restart | trigger operator | current lo/hi 1866/3875 | best 0xe02a 9287/19290
      | top 0xe03a 28145/58455 0xe06a 28145/58455 0xe07a 28145/58455 | current 80 MHz block 0xe02a ranked #11 9287/19290
[ARI] move 0xd02c -> 0xe02a: serve-ready=true stall 927 ms
[ARI] outcome committed (clients back after 12 s)
```

The DFS 80 MHz blocks rank higher on modelled airtime, but on an operator trigger ARI correctly does not pick
them. It takes the best non-DFS block, which is 36/80.

## Also verified

- **Capability selection:** `[ARI] firmware capabilities: 7.45.265 (metal-audited)`, keyed on the `ver` banner.
- **Country primitive** (`cyw43::set_country_down`, #1732):
  - US read back as US, with 84 chanspecs;
  - DE read back as DE, with 66 chanspecs;
  - RO was restored each time;
  - each switch took about 30 ms, and the AP came back on 0xe02a.
- **Mission Control HTTPS after #1736** (x25519-dalek 3): TLSv1.3, X25519, CHACHA20-POLY1305, 200 in about 8 ms; 0 TLS errors.

## Open (plan §3 metal rows)

- **M6:** width step-down with a refused 80 MHz.
- **M9:** a forced rollback.
- **M10:** DFS plus radar in a scheduled window.
- **M12:** a 7-day soak with a weekly window.
- **Client matrix:** iPhone, Android and WPA2-only (M7/M8).

## G56: calibration history across reboots (2026-11-30)

Image `rm13-g56` (main with #1764, plus the heqk session's #1772), flavour `ari,wifi-diag`. Logs:
`~/heqk-metal-logs/20261130-g56-arilog/` (`run.txt`, `ari3.txt`, `boot4.txt`).

| Step | Console |
|---|---|
| boot 1 | `[ARI] calibration history: 0 record(s) restored from the AriLog region` |
| `wifi diag bounce d02c` (to 44/20), then `wifi diag ari` | `decision change 0xd02c -> 0xe02a by restart`, `move … serve-ready=true stall 475 ms`, `outcome committed (clients back after 10 s)` |
| reboot | `[ARI] calibration history: 1 record(s) restored from the AriLog region` |

No panic, crash or FWTRAP over 4 boots.

**API after the reboot** (same boot, owner session; `calibration-after-reboot.json` in the log dir): `enabled:true`, `calibration.seq 1` with the one record intact (trigger operator, from 53292 = 0xd02c, to 57386 = 0xe02a, method restart, decision change, outcome committed, `recover_s 10`), `months` 2026-11: evaluations 1, changes 1, committed 1.

**Bench gotcha:** `wifi diag csa` does not update the AP loop's `chosen_cs`, so ARI still sees the old channel as
current. Set up a test with `wifi diag bounce` instead. ARI's own CSA path does update `chosen_cs`.

