<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Graph budget, third result: one bad device is held; three are not, and that is arithmetic (2026-12-20)

**This is the run of the third pre-registration
([`knir-graph-budget-preregistration-3-2026-12-20.md`](knir-graph-budget-preregistration-3-2026-12-20.md)),
on the 20-day recording, a development set. The primary recording is still unopened.**

*Known error, added 2026-12-22:* the extraction read IPv4 fragments after the first as flows: 135 false UDP
events of 886,425. Re-run without them, no rule's outcome on the arm of Amendment A2 changes (addendum C of
the [first pre-registration](knir-graph-budget-preregistration-2026-12-17.md)). The figures below are as
measured, with the error in.

By the pre-registered rule, **all 12 arms fail.** Every one fails the three-attacker variant (both3). No
constant was moved.

The failure has one cause, and it is a sum, not a tuning problem:

> nodes needed = normal traffic (about 5,400 nodes, 1,040 of them names)
> + attackers × (3,072 addresses + 1,024 names)

Three attackers need about 17,700 nodes and 4,100 names. The largest arm has 16,384 and 4,096. The
quotas are that large for one reason: a single laptop in the recording holds 3,488 edges. Every other
device holds under 1,000.

So the next step is a decision, not a fourth sweep. It is at the end.

## What was run

- **Data, device list:** as before (20 daily captures, 23,815,728 packets, 886,425 edge events, 29
  devices on 30 addresses). The captures were parsed again because an answer event now carries its device.
- **Tool:** `tools/neuro-research/graph_budget3.py` at commit `66a4247`, the commit of the
  pre-registration. After the run, three code-quality fixes were made to it (files closed with `with`, an
  unused variable); the run was repeated with the fixed tool and the result file is identical.
- **Result file:** [`knir-graph-budget-results-3-2026-12-20.json`](knir-graph-budget-results-3-2026-12-20.json).

## Result (pre-registered)

Lowest 7-day recall over the six query days, attackers' own edges excluded. **Bold** fails the rule. The
two answer-memory sizes differ only in the fourth decimal, so one column is shown (4,096 entries, today's).

**30 devices**

| Node / name cap | High water | recorded | scans1 | names1 | both3 | Arm |
|---|---|---|---|---|---|---|
| 8,192 / 2,048 | off | 1.0000 | 1.0000 | 1.0000 | **0.8362** | fail |
| 8,192 / 2,048 | on | 1.0000 | **0.8594** | **0.9554** | **0.8463** | fail |
| 16,384 / 2,048 | off | 1.0000 | 1.0000 | 1.0000 | **0.9538** | fail |
| 16,384 / 2,048 | on | 1.0000 | 1.0000 | **0.9554** | **0.8588** | fail |
| 16,384 / 4,096 | off | 1.0000 | 1.0000 | 1.0000 | **0.8472** | fail |
| 16,384 / 4,096 | on | 1.0000 | 1.0000 | 1.0000 | **0.8511** | fail |

**90 devices**

| Node / name cap | High water | recorded | scans1 | names1 | both3 | Arm |
|---|---|---|---|---|---|---|
| 8,192 / 2,048 | off | 0.9999 | 0.9999 | 0.9999 | **0.8379** | fail |
| 8,192 / 2,048 | on | 0.9999 | **0.9776** | **0.9889** | **0.9317** | fail |
| 16,384 / 2,048 | off | 0.9999 | 0.9999 | 0.9999 | **0.9565** | fail |
| 16,384 / 2,048 | on | 0.9999 | 0.9999 | **0.9889** | **0.9767** | fail |
| 16,384 / 4,096 | off | 0.9999 | 0.9999 | 0.9999 | **0.8379** | fail |
| 16,384 / 4,096 | on | 0.9999 | 0.9999 | 0.9999 | **0.9767** | fail |

Where recall is 0.9999 or 1.0000, worst-device recall is 1.0000 and walk recall is at least 0.9994, so
those cells pass all three criteria. The full figures per arm are in the result file.

## What the run does show

1. **One bad device is held, at every cap, without the high-water rule.** With high water off, every arm
   passes recorded, scans1 and names1 at both device counts. At 16,384 / 4,096 nobody else loses a single
   edge to a scanner (0 refusals for others) or to a name flood.
2. **8,192 / 2,048 holds one bad device only just.** It runs full (8,192 nodes; 2,048 names) and refuses
   others' new nodes 530 to 2,037 times under a scan, 41 to 123 times under a name flood. Recall stays
   above 0.999 because those edges get in on a later try. It passes the rule; it has no margin.
3. **The high-water rule as designed makes things worse for the heavy device.** It is the laptop that
   sits above the floor, so under pressure the rule refuses the laptop. With one attacker the arms with
   high water on fail where the same arm with it off passes. It helps only in the eight-attacker case at
   90 devices (7 devices below 0.99 instead of 27). **I would drop it in this form.**
4. **The answer memory that ships today is enough here.** I expected the 4,096-entry table to lose the
   walk at 90 devices. It did not: it evicted 57,311 answers before their 24 hours were up (3,638 at 30
   devices), and walk recall is still 0.9994. A device connects within moments of the answer, before the
   entry is pushed out. My prediction was wrong; no request against `os/neuro` follows from this run.
5. **The edge table is still not the bound:** at most 34,258 of 40,960 entries used, in the worst variant.
6. **More name room alone does not help three attackers.** 16,384 / 4,096 does worse on both3 than
   16,384 / 2,048 (0.84 against 0.95), because the extra names it admits fill the shared node cap.

## both8 (reported, not judged)

As expected, no arm holds eight attackers. Recall for the others is 0.84 with high water off, and up to
0.975 at 16,384 nodes with it on. Up to 27 of 90 devices fall below 0.99.

## The decision this leaves

The quota is sized for the heaviest honest device, and the caps divide by the quota. With today's
numbers the graph holds **one** misbehaving device in 1 MiB, **two** (by the arithmetic, not measured) in
1,152 KiB, and never three. There are two honest ways forward, and they are a product choice:

**A. Keep the full week for every device; accept "one bad device".**
16,384 nodes / 2,048 names, no high water: 1,024 KiB, exactly the D5 budget, 0 edges lost by others under
one scanner, a little lost under one name flood (names run full). Simple, and what this run supports
today. Weak point: two compromised devices on one network at once.

**B. Smaller share per device; a device over its share keeps its newest edges.**
Cut the quota to about 1,024 addresses and 256 names, and when a device is at quota let a new node
replace that device's own oldest one, where this run refused the new one. By the same arithmetic,
16,384 nodes then hold about eight bad devices. The cost is plain: the torrenting laptop would keep only
its most recent third or so of the week. Every other device in this recording is under 1,000 edges and
would lose nothing. **Not measured yet.**

My recommendation is **B**, because "several devices compromised at once" is the case a security graph
exists for, and a heavy device losing its oldest history is a cost that can be shown to the operator
honestly (the retention window per device). But B changes what "7-day recall" means for a heavy device,
so the pass rule has to be rewritten before it is measured, and that is an operator call.

Either way the measurement for the D5 amendment should be the primary recording, which nobody has looked
at. This recording has now been used three times to design against.

## For HomePods

Nothing here asks for a kernel change. Facts that bear on the layout:

- A node entry needs a creator (device id) and a reference count for the quota to work.
- Option B needs "find this device's oldest node", which is a scan or a per-device list. Its cost on the
  CM5 is the thing to measure before B is chosen.
- Your suggestion of a short answer wait (10 s or 120 s) looks right from finding 4, but this run did not
  test a short wait; it only shows that early eviction did not hurt.

## Limits

- One recording, looked at three times; 29 devices; 2016 traffic with little QUIC.
- The 90-device figures repeat the same devices, so they share names and addresses more than 90 real
  devices would. Node counts at 90 are optimistic.
- Attackers do not receive DNS answers, so a flood of the answer memory is not measured.
- No spoofed source addresses. Entry sizes and per-packet cost are assumed, not measured.
