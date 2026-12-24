# REL-08a: the Wi-Fi TX stall, what is known on 2026-12-24

Release gate item REL-08a reads "Wi-Fi TX-stall root cause (recovery: kick + wifiheal ladder)", blocked on "root
cause open — needs a documented trigger + self-heal metal evidence". This document collects the evidence. It
changes no gate line and no score; what the evidence is worth is the operator's decision (section 6).

**In short:** two different causes were filed under one symptom. One is host-side, has a documented trigger, and is
fixed in the shipping line. The other is firmware-side, has no documented trigger, and is healed by the same act
that fixes the first. No natural stall has ever needed more than the first step of the heal ladder.

## 1. The symptom

The access point stops transmitting to a station that is awake: the SDPCM transmit window is shut
(`tx_max == tx_seq`) while frames wait. One control frame from the host opens it again.

## 2. Two causes

| | A. the firmware withholds credit | B. the host reads nothing (credit starvation) |
|---|---|---|
| First seen | 2026-11-05, a phone on the AP, heavy sessions, PPPoE uplink | 2026-12-10, a 2 h stress row on main |
| Record | `heqk-ap-nat-investigation-2026-11-04.md`, table "2026-11-05 evening", steps 4 to 7 | `metal-evidence/20261210-sdio-credit-probe-metal.md` |
| What was observed | the host went on reading frames (`big_rx` rising) and the window stayed shut, the firmware holding 40 frames; no trap, quiet firmware console, station not in power save | under one-way downstream UDP the host has nothing to read, so it never sees a newer window |
| Ruled out then | init-time configuration, bus clock, receive drops (steps 1 to 3) | — |
| Trigger | **not documented**: "heavy session" is all that is recorded | **documented and repeatable**: `iperf3 -u -R` downstream at 50 Mbit/s or more on an image without `credit-probe` gives 79 to 119 heal kicks in 15 s and 40 to 77 % loss; a 300 datagram/s upstream trickle removes it |
| Where the fault is | the firmware (not root-caused) | the host: the window is only learnt from frames it reads |
| What ends it | one control frame (2 of 2 within about 5 ms); a bare device interrupt does not (0 of 2) | one control frame, whose reply carries the window |

**Why A is not B.** Read from the code on main (and the same in the image of 2026-11-05): every frame the host
reads successfully, on any channel, overwrites the window from its header (`cyw43.rs`: `apply_window`, called from
the single-frame read, the vectored read and the superframe header). `big_rx` counts single frames whose
remainder was read in block mode, and that read applies the frame's window. So in A the host was applying the
window again and again and it stayed shut: the value was the firmware's own. B needs the host to read nothing,
which was not the state in A. The two can coexist; `wifiheal` keeps a class for each.

Not decidable from the repository: why the firmware withholds credit in A.

## 3. What the shipping line does about it

- **`credit-probe`** (in the shipping line): when frames wait and the window has been shut for 2 ms, the loop writes
  one harmless control frame, at most one every 2 ms. That is the same act as the heal kick, 50 times sooner. It
  was built for B. Because a control frame is also what ends A, it acts on A too: an A stall that a probe opens
  never reaches the kick.
- **The heal ladder** (`wifiheal.rs`), for what the probe does not open: a kick at 100 ms, repeated every 500 ms;
  a BSS bounce at 10 s; a firmware reload if a freeze returns within 120 s (at most 2, with back-off); then one
  reboot, then Wi-Fi off.

## 4. Self-heal evidence on metal

| Date | Image | Traffic | Result |
|---|---|---|---|
| 2026-11-05 | bench images of that day | a phone, heavy sessions | kick recovered 5 of 5 in 103 to 142 ms, then 62 of 62; serial summary of the day: 84 episodes, all ended by the kick, none reached 2 s |
| 2026-11-13 | `m15heal`, bench only | **injected** freeze and firmware halt | the whole ladder: `WIFIHEAL: PASS (51/51)` (kick, bounce, reload, second reload, one reboot, degrade) |
| 2026-11-27 | 72 h soak candidate | soak traffic | 0 bounces, 0 reloads; 105 kicks that the record attributes to a control-reply timeout, another mechanism |
| 2026-12-10 | main, no probe | 2 h mixed (TCP up and down, UDP down 60M, HTTP, DNS), a Pi 4 as station | 6,987 kicks, 0 bounces, 0 reloads; UDP down lost about 52 % (cause B) |
| 2026-12-10 | shipping line + `credit-probe` | the same 2 h | **0 kicks**, 63,497 probes, UDP loss mean 0.09 % |
| 2026-12-24 | main + bench graph features (the shipping line with `credit-probe`) | a phone in ordinary use for 20 min, 3 stations joined | 9,149 probes, **2 kicks**, 0 bounces, 0 reloads; state ok throughout |

What this shows:
- Every natural stall on record ended at the first step (a control frame). None reached the bounce.
- The steps after the kick are proven with injected faults only.
- With the probe in place, a Pi 4 as station needed no kick in 2 h. A phone needed 2 in 20 minutes: twice the
  window stayed shut for 100 ms although probes were being written. Those two are the only events on record that
  could be cause A surviving the probe. Their detail was not captured (the session was run for another purpose).

## 5. What is still missing

1. **A trigger for cause A.** None is documented. The 2026-12-24 session suggests a phone's ordinary traffic can
   reach the kick about once in 10 minutes, which is a rate, not a trigger.
2. **Telling A from B at the moment it happens.** Today a probe or a kick does not record whether the host had
   read frames while the window was shut. Counting that (frames read during the shut interval, at each probe and
   each kick) would separate the two causes in any future run, on any traffic. It is a bench counter, not built.
3. **The ladder beyond the kick on a real fault.** Nature has not exercised it.
4. **The root cause of A** is in the firmware. No vendor case is on record for it (the open cases are for
   REL-08b).

## 6. For the operator

The gate line asks for "a documented trigger + self-heal metal evidence" and a root cause. As the evidence stands:

- **For cause B** all three exist: the cause, a repeatable trigger, and the fix measured on metal.
- **For cause A** there is a mitigation proven on every natural event, no trigger, and no root cause.

Three ways to read that, none taken here:
1. Split the item: B closed on the 2026-12-10 record; A kept open, or moved to the vendor firmware item.
2. Keep it as one item until the counter of section 5.2 has run on a phone session and on the soak, and decide
   on what it shows.
3. Accept A as mitigated for the release, with the injected ladder evidence standing in for the steps nature has
   not reached, and say so in the item.

Raw logs are on the bench host under `~/heqk-metal-logs/` (`20261105-ap-serial.log`, `20261210-stress/`,
`20261210-credit-probe/`, `20261224-graphphone/`).
