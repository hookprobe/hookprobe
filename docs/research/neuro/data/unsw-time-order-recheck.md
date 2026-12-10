# UNSW-IoTraffic time order: re-check of the older scripts (2026-12-10)

**Answer.** The out-of-order timestamps in the UNSW captures change **no rule result**. No peak, level, trip or
incident changed in any rule or meter measured on UNSW. That covers rule 132 R-M6 (doc 65), the HTTP lens (docs 65/66),
rule 135 (doc 98), the E6 rules (doc 101) and the E5 meters (doc 102). The DNS lookups behind the D1 detector are
identical. The hour windows behind the DNA and D1 model data change slightly:

- DNA v1 windows (dev half): 2.1% of windows differ, plus 66 duplicate half-windows (0.4%).
- D1 hour records: 0.65% differ.

All of these windows are benign either way.

## 1. What is wrong with the captures

Doc 101 §8 found that 19 of the 27 per-device captures jump backwards in time. A full profile:

- **The files are in-order stretches, joined one after another.** Each file has 1 to 58 of them, 95.5 M frames in all.
  When a file has more than one stretch, the next one usually starts some hours before the previous one ended.
- **The overlapping stretches are not copies.** 0 frames are repeated across stretches: each frame is compared by its
  timestamp and a hash of its bytes. Those hours really hold traffic from two stretches.
- **14 frames carry bogus timestamps,** in the years 1970 to 2012, across 5 files.

So a reader that goes through a file in order sees each overlap twice, half at a time. A window that does not guard
against a negative time gap can also stay open across a jump: that was the doc 101 bug.

## 2. Method

1. **Sorted copies.** `lab/unsw_sort_pcap.py` splits each capture into its stretches and merges them by timestamp
   into a classic pcap, kept outside the repo.
   - For every file, the frame count and an order-independent digest of (timestamp, frame bytes) match the
     original. 27 of 27 pass, 95,543,405 frames in all (doc 65 counted 95.5 M).
2. **Same scripts, two inputs.** Every UNSW meter was run unchanged at main `d3e81ff7` on both the original and the
   sorted copy, with the same arguments as its doc: the dev half for docs 98/101/102, both halves for doc 65.
   `lab/unsw_order_cmp.py` lists every output number that differs.
3. **Converters.**
   - `lab/unsw_order_dna.py` runs `bench/unsw_to_dna.py`'s `one()` with the dev half. Any lookup build serves,
     because both inputs use the same one.
   - `lab/unsw_order_d1.py` runs `bench/d1_run.py`'s UNSW extraction and `unsw_to_d1.py` (default exact peer key).

Readers that were not re-run, with the reason:

- `unsw_to_dna_conn.py` and `pcap_to_dna.py` share `unsw_to_dna.py`'s connection and hour logic; doc 37 measured
  31,676 of 31,676 windows identical to it.
- `unsw_to_flows.py` has the same idle logic.
- `gen_t0_unsw.py` renders cards from those hour windows.
- The `d1fix_run.py` extraction is the same code as `d1_run.py`'s.

UNSW is spent and evaluation-only (doc 65), so these runs are a disclosed re-check, not a new look. Nothing was
tuned on them.

## 3. Results

### 3.1 Rules and meters (original vs sorted, every output number)

| Script (doc) | Files | Files with any difference | What differs |
|---|---|---|---|
| `bench/rm6_sim.py` benign, rule 132 R-M6 (doc 65) | 27 | **0** | nothing |
| `lab/e6_r131.py`, rule 131 windows (doc 101 §8) | 27 | **0** | nothing |
| `lab/http_lens_sim.py`, HTTP lens (docs 65/66) | 27 | 1 | one variant's counters on BelkinWemoMotionSensor: requests 200,919 → 200,917, capped 122,472 → 122,486. Incidents and alert windows are unchanged |
| `lab/e5_benign.py`, E5 meters (doc 102) | 27 | 4 | the count of UDP frames read as replies, by at most 28 per file. Peaks and histograms are unchanged |
| `lab/e6_benign.py`, E6 rules (doc 101) | 27 | 8 | rule 135's seconds-with-traffic count only, at most 21 seconds per file (NestDropCam 599 → 578). Peaks are unchanged |
| `lab/r135_unsw.py`, rule 135 (doc 98) | 27 | 8 | frames outside the window, at most 22 per file. Peaks (25 kernel, 36 rm8) and trips (0) are unchanged |

These are the scripts as fixed in doc 101 §8 (no window stays open across a negative gap). Before that fix, the
doc 101 rule-131 reading was wrong, and doc 101 §8 corrects it. The overlapping hours, read half at a time, move no
peak in any meter.

### 3.2 DNS lookups (D1 detector, `bench/d1_run.py`)

All 27 devices give **identical lookup lists** in either order: 352,598 lookups. A lookup is matched to its answer by
transaction id and name, so the order between stretches cannot change it.

### 3.3 Hour windows (model data)

| Converter | Windows (original → sorted) | Duplicate windows in the original | Windows whose content differs |
|---|---|---|---|
| `bench/unsw_to_dna.py`, dev half (DNA v1: docs 28, 31, 35, 37) | 16,692 → 16,528 | 66 (an hour split in two) | 341 of 16,528 (2.1%) |
| `unsw_to_d1.py`, all hours (D1: docs 17–20) | 83,181 → 83,181 | 0 | 539 of 83,181 (0.65%) |

**Where the DNA windows differ.**

- **An hour that is closed and then seen again.** The converter emits it a second time.
- **Baselines.** A window's "previous 24 h" baseline is taken in reading order, not in time order.
- **Connections across a jump.** Connections that span a jump are merged or split differently.
- **The dev half's edge.** On 5 devices (AugustDoorBell, HPPrinter, NestDropCam, WithingsSleepSensor, iHome),
  9 to 26 hours fall in the dev half in the original order but not in the sorted one. The opposite happens for
  up to 4 hours. These are the devices whose files carry the bogus timestamps or the most stretches. The cause was
  not traced further. The original order is the frozen converter's definition of the dev half: D1 (doc 61 §8) and
  every later doc used it as it was, so nothing downstream mixed two definitions.

**What this means for the model results.**

- Every one of these windows is benign.
- A benign rate (false alerts per window) measured on them can move by at most the share of windows that differ:
  about 2.5 percentage points for DNA v1 and 0.65 for D1. In practice it moves far less, because most of the
  differing windows are a few connections apart.
- No model result was re-run here. A result whose margin to its gate is under 2.5 points on UNSW dev windows would
  need a re-run before it is relied on. None was checked.

## 4. What changes

- **No correction to HomePods.** No shipped or proposed rule number changes.
- **Doc 102 §7** now points here instead of saying the older readers were not checked.
- **New scripts should read UNSW through sorted copies,** or guard every window with `0 <= t - start < W`, as
  docs 98/101/102 now do.

## 5. Reproduce

```bash
python3 -I tools/neuro-research/lab/unsw_sort_pcap.py <capture> <out.pcap> <tmp dir>
```

```bash
python3 -I tools/neuro-research/lab/unsw_order_cmp.py e5 e6 r131 r135 rm6 lens
```

```bash
python3 -I tools/neuro-research/lab/unsw_order_dna.py <original> <sorted> <lookup build dir>
```

```bash
python3 -I tools/neuro-research/lab/unsw_order_d1.py <original> <sorted> <cut day>
```

`unsw_order_cmp.py` reads `~/.cache/hookprobe-neuro/tocheck/{orig,sorted}/<tool>/<device>.json`. Each file is the
standard output of that tool's own usage line, run on the original or on the sorted capture.

| Script | SHA-256 (first 16) |
|---|---|
| `lab/unsw_sort_pcap.py` | `2aac35f309417a62` |
| `lab/unsw_order_cmp.py` | `20ee42f21c39c89c` |
| `lab/unsw_order_dna.py` | `e641f31983e55dde` |
| `lab/unsw_order_d1.py` | `e33fbaf63d0511b1` |

Runs 2026-12-10 on the Mac:

- sort about 14:30–14:35 EET;
- meters 14:36–14:41 EET;
- DNA windows 14:41–14:42 EET;
- DNS and D1 14:43–14:45 EET.

Only aggregates are recorded; no addresses or MAC suffixes.
