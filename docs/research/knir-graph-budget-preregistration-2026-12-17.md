<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Graph budget: pre-registration of the measurement ADR 0089 D5 asks for (2026-12-17)

**Status: the primary run is pre-registered and not run. Addendum A was run on 2026-12-17: every size
fails; see [`knir-graph-budget-results-2026-12-17.md`](knir-graph-budget-results-2026-12-17.md), which also
corrects addendum A's device count (29 devices on 30 addresses, not 30 on 31).** No number below has been computed on real traffic. Everything in
"Fixed in advance" was written before the recording was opened for this purpose, and the tool's
constants match it. The measurement is blocked on the data (last section).

## Question

[ADR 0089](../adr/0089-evidence-graph-and-service-contracts.md) D5 proposes 40,960 edge entries of 16
bytes (640 KiB) for the evidence graph on the CM5 and a seven-day window, and says the schema is not
frozen until a replay shows the window those numbers give. This fixes how that replay is judged.

**How many 16-byte edge entries does a bounded table need so that what it holds equals an unbounded
reference over a seven-day window?**

## Data

UNSW-IoTraffic (Dryad `doi:10.5061/dryad.w0vt4b94b`, version 392848, CC0-1.0): 27 consumer IoT devices,
about 203 days, `pcaps.zip` (SHA-256 `feb647d4…`). The whole recording is used, in time order across
devices. No label, detection or model score is involved, so the dev/test split of document 17 does not
apply; nothing here spends a held-out set.

**What this recording cannot show.** It is a lab of IoT devices with no people. Phones, laptops and
televisions reach far more names and addresses than a smart plug does. A result on this recording is
therefore a **lower bound on the need**: a size that fails here fails in a home; a size that passes
here is not shown to pass in a home. The pre-registration of document 17 says the same of its nuisance
rates.

## Fixed in advance

**Tool.** `tools/neuro-research/graph_budget.py` (`--selftest` passes). The packet parser and the rules
for a new connection, a DNS query and a registered domain are those of the frozen
`tools/neuro-research/unsw_to_d1.py` (document 17).

**Edges.**

| Edge | From → to | Event |
|---|---|---|
| asked | device → name | a DNS query the device sent; the name is the registered domain |
| answered | name → address | each A / AAAA answer in a DNS response sent to a device |
| connected | device → address, keyed with destination port and protocol | a new connection: a TCP SYN without ACK, or a UDP 5-tuple idle for 120 s or more |

Broadcast and multicast destinations are not edges. A repeated edge updates its last-seen time and adds
no entry.

**One difference from the ADR's table, stated here so it is not found later.** ADR 0089 D1 names a
"destination (address and port)" node. In a 16-byte entry it is cheaper to make the address the node and
carry the port and protocol on the `connected` edge: two 16-bit node indexes, kind, confidence, port,
first seen, last-seen delta and count come to exactly 16 bytes, with the protocol folded into the kind.
The measurement uses that form. If it is kept, D1's table needs a one-line amendment.

**Table.** Set-associative, 8 entries a set, the shape of the kernel's `NameTable`
(`docs/research/neuro/20_TEMPORAL_EVIDENCE_CONTRACT.md`). A miss in a full set evicts the entry of that
set seen longest ago. No global ordering is kept, because the kernel form would not keep one.

**Sizes.** 10,240; 20,480; **40,960** (the ADR's proposal); 81,920; 163,840 entries.

**Devices.** The recording as it is (27 devices), and each device three times (81 devices, above the
ADR's 64). A copy has its own `asked` and `connected` edges and shares names, addresses and `answered`
edges with the original, as three devices of one model would.

**Queries.** At the end of every UTC day after the first 14 days, for windows of 1, 3, 7 and 14 days:

- **recall**: of the reference's edges last seen inside the window, the share the bounded table holds;
- **worst-device recall**: the same, for the device with the lowest share;
- **walk recall**: of the two-hop walks device → name → address whose two edges are both inside the
  seven-day window in the reference, the share whose two edges the bounded table holds;
- the nodes and the names the bounded table's entries refer to.

**Pass, for a size and a device count** (all must hold on every query day):

1. seven-day recall ≥ 0.999;
2. seven-day worst-device recall ≥ 0.99;
3. seven-day walk recall ≥ 0.999;
4. nodes ≤ 8,192 and names ≤ 2,048 (the ADR's node and name tables).

**What is reported whatever the outcome.** For 27 and for 81 devices: the reference's live edges for
each window (median and maximum over the query days); for every size, the minimum of each measure, the
evictions, and the evictions of an entry still inside each window; the smallest size that passes; and
for 40,960 entries the longest of the four windows that meets criteria 1 and 2.

**How the result is read.**

- 40,960 passes at 81 devices: the ADR's number stands **as a lower bound**, with the caveat above.
- 40,960 fails and a larger size passes: the operator chooses between that size and a shorter window,
  with the figures in front of them.
- No size passes: the 16-byte, 8-way form is not enough as designed, and D5 is rewritten.

No constant in the tool is changed after the first run on the recording. A second run with different
constants is a new pre-registration.

## Not measured here

- **The skeleton** (edges an incident reaches, kept after eviction). The recording has no detections;
  this needs a recording with attacks and gets its own pre-registration.
- **SNI, ALPN and JA4 on the `connected` edge.** They are attributes of an entry, not entries; whether
  they fit the 16 bytes or need a side table is a design question, not a count.
- **`needs`, `caused by`, `restored`, `labelled` and model edges.** Their numbers are small and bounded
  by the supervisor's table, the journal and the owner's actions.
- **CPU per event** on the CM5. One hash and up to 8 compares per edge event is the design; it is
  measured when the Rust table exists.
- **A lived-in home.** See "Data".

## Blocked on the data

The recording is not on the machine this was written on, and it cannot be fetched from there: Dryad's
API answers 401 without an account's token and its download page answers 403 to a script (checked
2026-12-17; document 61 records the same, and that the operator downloads it by hand). The run is one
command wherever `pcaps.zip` or its extracted files are, with the device list used for D1:

```bash
python3 -I tools/neuro-research/graph_budget.py <pcaps.zip or its directory> --macs <device list> --out graph-budget.json
```

It prints the table and writes the full result. The JSON holds counts and ratios only: no name, address
or MAC. On this tool's own timing (about 270,000 packets a second to extract, 77,000 events a second to
replay, one core, synthetic input) the 95.5 million packets should take well under an hour.

## Addendum A — a second recording that can be fetched, fixed before it is opened (2026-12-17)

**Why.** The primary recording is still blocked. A second one from the same laboratory is reachable from a
cloud session, and it contains what the primary lacks: people's devices.

**Data.** UNSW "IoT traffic traces" (Sivanathan et al., IEEE TMC 2018;
`https://iotanalytics.unsw.edu.au/iottraces.html`): 20 daily packet captures, 2016-09-23 to 2016-10-12,
licence MIT-0 as stated on that page. The device list published with it
(`resources/List_Of_Devices.txt`) has 30 devices on 31 MAC addresses (one camera has a wired and a wireless
address, so the tool counts 31): 23 IoT devices and **7 that people use** (a tablet, two Android phones, an
iPhone, a laptop, a MacBook, and one listed as "MacBook/Iphone"). The gateway's line is removed from the
list; every other line is used as published.

It is the same testbed and partly the same weeks as the primary recording, so it is not independent of it.
It is not the recording D5's decision was pre-registered on, and it does not replace that run.

**Fixed.** Everything in "Fixed in advance" above, unchanged: the tool at the commit that carries this
addendum, its constants, the edges, the table, the five sizes, the queries, the pass rule. The device
multiples are the list as it is (31 addresses) and three times (93). With a 14-day warm-up, 20 days of
capture leave about five query days; that is stated, not adjusted.

**How it is read.**

- It is **supporting evidence** for D5, reported with the same table. It cannot close D5's open item by
  itself: it is short (the 14-day window is barely filled), and seven personal devices in a laboratory are
  not a household.
- It is also the tool's first run on real packets. If the tool is found wrong on real traffic, it is fixed,
  the fix is named in the results, and the run is repeated; a change to a constant or to the pass rule is
  not a fix.
- One extra figure is reported because this recording allows it: the live seven-day edges of the 7 personal
  devices and of the 23 IoT devices separately (reference only, by device), so the size of the caveat in
  "Data" above can be seen. It is descriptive and has no pass rule.

## Addendum B — the primary run is against the form of ADR 0089 Amendment A2 (2026-12-20, before the recording is opened)

The primary recording has still not been fetched or opened. Since this document was written, three runs on
the second recording changed the design (results [1](knir-graph-budget-results-2026-12-17.md),
[2](knir-graph-budget-results-2-2026-12-17.md), [3](knir-graph-budget-results-3-2026-12-20.md)), and the
operator chose one form. The first design, which "Fixed in advance" above describes, is known to fail and
will not be run on the primary recording. This addendum replaces it.

- **Tool:** `tools/neuro-research/graph_budget3.py`, unchanged, all constants as committed.
- **The arm that is judged:** 16,384 nodes, 2,048 names, no high water, answer memory 4,096 entries in 4
  ways (`16384/2048/nohw/4096x4`). The other arms are run and reported, not judged.
- **Devices:** the dataset's list as published, and each device three times.
- **Variants judged:** recorded, scans1, names1. **Reported, not judged:** both3 and both8, which this form
  is already known not to hold.
- **Pass rule:** in every judged variant at both device counts, the lowest value over the query days:
  7-day recall ≥ 0.999, worst single device ≥ 0.99, two-hop walk recall ≥ 0.999.
- **Warm-up and attack day** as in the tool (14 days; day 16). The recording is six months, so there are
  many more query days than the six of the second recording; none is dropped.
- **Reading:** a pass makes Amendment A2's numbers final. A fail is reported as it is, with the counter
  that caused it, and A2 goes back to the operator. No constant is moved after the recording is opened.

## Addendum C — fragments after the first are skipped (2026-12-22, before the recording is opened)

HomePods found a defect in the extraction while building the kernel's feed (#2664, 2026-12-21):
`unsw_to_d1.parse` does not look at the IPv4 fragment offset, so the payload of a fragment after the first
was read as a pair of ports and could become a false UDP flow. The kernel's feed skips those fragments.

Its size on the second recording, measured 2026-12-22 by running the extraction both ways on all 20 days:

- 17,245 such fragments among the packets, on 7 of the 20 days;
- **135 false `connected` (UDP) events of 886,425** (0.015 %); no `asked`, `answered` or TCP event changes;
- through the judged arm of addendum B (recorded, scans1, names1 at 30 and 90 devices): the pass or fail of
  every rule, the worst-device and walk recall and the node counts are identical. One figure moves, the
  7-day recall at 90 devices, from 0.99993202 to 0.99993186.

The three published results stand as they are; this is their known error.

**For the primary run, addendum B's "unchanged" is amended in one point:** `graph_budget3.py`'s extractor
skips an IPv4 fragment after the first and counts it (`later_fragments`), so that the measurement counts
what the kernel's feed counts. Nothing else in the tool, the arm, the variants or the pass rule changes. The
primary recording has still not been fetched or opened.
