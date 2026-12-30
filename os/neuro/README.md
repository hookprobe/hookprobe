# os/neuro — HookProbe Neuro, stage 1: temporal security engine

Stage 1 of the decision in [`docs/research/neuro/13`](../../docs/research/neuro/13_FINAL_ARCHITECTURE_DECISION.md),
approved 2026-11-18:
- the per-device behavioural memory ("Neural DNA") as integer-only `no_std` Rust;
- packaged as an EL0 excursion server for heqk;
- **with no kernel change**.

The engine **observes and scores**. It never decides enforcement (ADR 0023, contract C9).

| Crate | What | Target |
|---|---|---|
| [`neuro-core/`](neuro-core/) | the engine: integer streaming DNA. No `unsafe`, no allocation, no float, no dependencies. | any (`no_std`); tests on the host |
| [`neuro-l1/`](neuro-l1/) | **candidate, not deployed:** the DNA v1 host-hour vector in fixed point + the frozen M3 S1 model's integer twin (docs 31, 35). Not used by the kernel; gated on doc 35 M4 and a signed package (D3) | any (`no_std`); tests on the host |
| [`neuro-ownnet/`](neuro-ownnet/) | **not called by the kernel:** is a network heard in a Wi-Fi scan a copy of the owner's own? Fixed rules, no model ([doc 109](../../docs/research/neuro/109_COPIED_NETWORK_COVERAGE_AND_SEPARABILITY_PLAN.md)). Host-tested on built beacons only | any (`no_std`); tests on the host |
| [`el0-graph/`](el0-graph/) | the evidence graph server (ADR 0089 D4), a shell around `neuro-core::graphsrv` with the A2 table in `.bss`. **In the shipping image since 2026-12-30** (#3343); hosted by `os/kernel/kernel/src/graphhost.rs` | `aarch64-unknown-none-softfloat` |
| [`el0-neuro/`](el0-neuro/) | the EL0 server: shared-IO ABI (`hal::neuroabi` v1, shared with the kernel host `os/kernel/kernel/src/neuro.rs`), 64 device slots in `.bss`, commands EVENTS / CLOSE_HOUR / RESET_DEV / INFO | `aarch64-unknown-none-softfloat` |

## Verification status — read before relying on it

| Claim | Status | Evidence |
|---|---|---|
| The integer design loses nothing against the float DNA | **measured** (Python integer reference vs float, same experiments) | synthetic, 5 seeds: AUC 0.999 = 0.999 (10 days); **0.929 vs 0.928** (12 h cold start); identical per-kind detection, drift alerts and nuisance. IoT-23: Hue honeypot **2.00 alarms/day in both**; onset 14/14, all novelty-driven, in both. `docs/research/neuro/data/e-n0-*` |
| The Rust port equals the integer reference bit for bit | **passed** (host, rustc 1.99.0-nightly 9f36de775 2026-07-19, the heqk pin) | `neuro-core/tests/golden.rs`: 1,200 hour closes (155 alarms, Bloom rotations at 168/336 h), every score part and the final profile bit-exact; 27 unit checks; **1,296 B per device** (real struct size) |
| `el0-neuro` builds for heqk | **passed** for `aarch64-unknown-none-softfloat`, QEMU and CM5 variants; clippy clean | CM5 ELF: code 5.4 KB RX at 0x1_4026_0000, rodata 512 B R, **.bss 83 KB RW with 0 bytes in the file**: about 6 KB embedded in the kernel image. **Zero FP/SIMD instructions** (objdump) |
| Peer keys for the data plane (`neuro-core::peerkey`) equal the Python reference bit for bit | **passed** (host) | `neuro-core/tests/peerkey.rs`: 3,000 keys in 5 modes and 4,000 name-table operations (64-entry table, evictions) identical to `unsw_to_d1.py`; `NameEntry` 32 B, `NameTable<4096>` 128 KiB |
| Runs in QEMU-heqk | **passed** (2026-11-22, behind the kernel feature `neuro`; in the MVP shipping flavour since 2026-11-23, #1522) | `os/kernel/tools/neuro-qemu.sh`: `[P-neuro-golden]` 1,200/1,200 closes bit-exact through the permanent ABI (`hal::neuroabi`, v1.1) + EL1 reply validation; fault containment, complaint/reset, backpressure, isolation. Design: [`docs/design/heqk-neuro-integration.md`](../../docs/design/heqk-neuro-integration.md) |
| The evidence graph's fixed tables (`neuro-core::graphtab`, ADR 0089 Amendment A2) equal the Python reference bit for bit | **passed** (host, rustc 1.97.0). Behind the crate feature `graphtab`, which the kernel's `graphsrv` switches on: in the shipping image since 2026-12-30 (#3343), one hour under load on the CM5 | `cargo test --release --features graphtab`; `neuro-core/tests/graphtab.rs`: 1,000,000 operations in three configurations, 430 checkpoints (every counter and a digest of all edges and nodes) identical to `tools/neuro-research/graph_table_ref.py`; the two-hop walk from every device (112 walks) identical too, 106 µs a walk on the host at A2 size; a table made with `zeroed()` + `init` equals one made with `new`; 9 unit checks; edge and node entries 16 B, `A2Tab` 920,192 B; builds for `aarch64-unknown-none-softfloat`. Through this layout the 20-day recording gives the same edges as the measured model, with no node refused for a full bucket. Above about 86 % full the two-bucket layout refuses nodes before the cap (see the module's limits) |
| The evidence graph server (`neuro-core::graphsrv`, `el0-graph`; ADR 0089 D4) gives the reference table through its wire format | **passed** on the host; in the shipping image since 2026-12-30 (#3343). Hosted by heqk behind the bench feature `graphsrv` since 2026-12-21 (#2723, `[P-graph]` in QEMU, run by HomePods); fed from traffic since #2729 and run on the CM5 by HomePods (2026-12-23 and 12-24, a scripted Pi and one phone; bench only, not in the shipping image) | `neuro-core/tests/graphsrv.rs`: the 200,000-operation workload sent as events in uneven batches gives the same 200 checkpoints; every device's walk, paged 50 records at a time and decoded as the kernel would, equals the reference; reset, then the same again; 200,000 commands of malformed and random bytes: no panic, never more output than room. An answer sent before its connection stores nothing and is counted (`answers_unused`, format 0.2). Every edge the events write is stamped by the server from the kind of event, not from a field of the record (ADR 0089 D2 rule 1; format 0.3). Format 0.4: a name the connection said (`EV_NAME_SAID`) is `Observed`, a name joined from a DNS answer (`EV_NAME_JOINED`) is `Inferred`, and the two are separate `answered` edges; a third workload of 200,000 operations with both gives the reference's 200 checkpoints through the table and through the wire format. Format 0.5: the old `EV_ANSWERED` (kind 2) is refused. Format 0.6: `CMD_EVENTS_INFERRED`, for a writer with only the `Inferred` capability, applies a joined name and refuses every other kind (ADR 0089 D10's last gate). Format 0.7: the learning record (ADR 0089 D6, Amendment A3): an owner's label (`CMD_LABEL`, Declared) and the outcomes of an action (`CMD_OUTCOME`, Observed or Verified) in 512 records of 16 bytes, numbers only, read back with `CMD_LABELS`; host only, nothing in the kernel sends them yet. Format 0.8: `CMD_EXPLAIN` gives what the table holds about one device and one address (the incident view's join, ADR 0089 Amendment A4), equal to the matching records of the full walk on the reference workload; host only. Hostile devices against the A2 table are measured in `tests/graphtab_adversary.rs`: no honest edge is lost; made-up devices can fill the node table and one device can take every free name place. The kernel's feed sends the two events since #2772 (QEMU; not run on the CM5) `el0-graph` for `aarch64-unknown-none-softfloat` (QEMU and CM5 link maps, built with stable 1.97.0, not the heqk pin): 7.5 KB code, `.bss` 920,224 B with 0 bytes in the file, ELF 15.5 KB, zero FP/SIMD instructions |
| Data-plane adapter (doc 20 §2) | **passed** (host parity with the reference converter + `[P-neuro-dp]` in QEMU) | [`neuro-dp/`](neuro-dp/): frames -> fingerprints in EL1, bounded state |
| `neuro-l1` equals the Python DNA v1 + S1 reference | **passed** (host): every S1 decision equal, every u8 feature within 1 quantum | `neuro-l1/tests/parity.rs` on 140 real dev windows (CI); locally on every CTU-13 dev + test window (771) and the IoT-23 test windows (see `neuro-l1/README.md`) |
| Runs on CM5 | **passed** (metal, shipping feature set + `neuro`) | `docs/design/metal-evidence/20261122-neuro-p3-cm5.md` (A/B under Wi-Fi load), `20261122-neuro-fault-cm5.md` (fault containment), `20261123-neuro-6h-cm5.md` (6 h, 0 dropped), `20261123-neuro-excursion-cm5.md` (EVENTS < 1 µs avg, CLOSE_HOUR 4 µs), `20261123-neuro-api-cm5.md` (`GET /api/neuro`). Status register: `docs/design/heqk-neuro-status.yaml` |

## Run the checks

```bash
cd os/neuro/neuro-core && cargo test --release --features graphtab -- --nocapture
```

```bash
cd os/neuro/el0-neuro && cargo build --release --features cm5
```

To regenerate the vectors (deterministic; also regenerates `neuro-core/src/log2_lut.rs`):

```bash
python3 -I tools/neuro-research/gen_golden.py os/neuro/neuro-core
```

## Design points that matter for heqk

- **Memory:** about 1.2–1.3 KiB per device, including the hour aggregator. Python estimate 1,214 B;
  the exact Rust size is printed by the golden test.
  - 64 devices take about 85 KiB of **zero-initialised `.bss`**, initialised per slot on first use.
  - The table therefore adds nothing to the ELF the kernel embeds. The kernel image has ~33 KB of
    headroom; the server's code still counts against it.
- **Address range:** proposed at `0x1_4026_0000`, in the unused gap between `el0-lansvc` and `el0-hsh`
  inside the 4 MiB GB5 window. The whole server, including IO, ends before `0x1_4030_0000`.
- **State:** lives in the server's own pages. The kernel must keep them across excursions, as for
  `el0-wpa`. A fault or reset loses the memory, and the DNA relearns through the cold-start path.
- **Privacy and input:**
  - the kernel sends **fingerprints**, not addresses or names;
  - every record is bounds-checked;
  - a malformed batch returns `ST_BAD_INPUT`;
  - a panic ends only the excursion.
- **Guarded learning:**
  - calm hours teach;
  - alarming hours teach only cold-slot statistics;
  - a new peer becomes normal after 6 alarming hours (8-entry pending table per device).

## Known open items

1. **DNS signal on quiet devices.** One NXDOMAIN in three queries is a 33% share and raises an alarm.
   The golden vectors show this, the float DNA has the same formula, and IoT-23 has no DNS to test it.
   It needs a minimum query count before the NX term counts. That fix belongs on a dev split of real
   DNS data, not here.
2. **Evidence only (decided by D1, `docs/research/neuro/17`–`19`).** On six months of real IoT traffic the
   engine detects every injected attack class but raises 72 benign deviations per device per week, and
   neither a DNS rule, service-keyed peers nor a per-device threshold makes it quiet without losing
   detection. Its result is therefore **evidence, never an alert**. The kernel-side wiring (HomePods) is
   specified in `docs/research/neuro/20`: service-keyed peer fingerprints (`neuro-core::peerkey`, below),
   an hourly `CMD_CLOSE_HOUR`, and a "behaviour deviation" evidence node with the driver named.
3. Multi-day benign traffic for the nuisance rate (`docs/research/neuro-engine` E-BM2).
