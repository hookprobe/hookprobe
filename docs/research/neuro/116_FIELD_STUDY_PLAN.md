# 116: Field study in a lived-in home (M6): plan (2026-12-27)

**Status: draft plan. Nothing is approved, built or running, and no household traffic has been read for it.** The operator's decisions are in §8.

## 1. Why

Four open questions of doc 63 §9 wait for the same thing: ordinary traffic of a home with computers, phones and newer devices.

| Question | What is known | What is missing |
|---|---|---|
| Rule 118, bulk upload | quiet on three public sets; 2 alerts in 24 h of a real household (doc 115) | a rate per device; uploads over IPv6 |
| Rule 117, lateral movement | quiet on office computers (doc 115) | homes where devices connect to each other |
| Rule 150 (`slow`) | 0 on smart devices and office computers, 1 in 9 phone days (docs 111, 112, 114) | file sharing, games, phones for longer |
| `elf_http` and the Mirai control protocol, not in the kernel yet | 0 on homes, office and phones (docs 110, 112 to 114) | games, updaters and tools of a current home |

**The question:** how often does each of the five alert in one real home in 14 days, and does the owner recognise the cause?

## 2. What exists

- **DET-01:** 24 hours of a household's LAN mirror were captured on 2026-11-12, headers only, by the operator's decision, kept on the
  capture host and never uploaded. HomePods replay them through the kernel. The tool is `tools/detbench/home-capture.sh`.
- **The counters** `slowscan`, `dropscan`, `ctlscan` and `bulk` read a capture on standard input, so `tcpdump -w -` can feed them live.
- **heqk itself** keeps detections sealed on the device (`evlog.rs`, about 82,000) and lists them in Mission Control. It does not record for
  how long each device was present, which a rate needs. DET-01 counted alerts for the whole home, not per device.

## 3. Method

**Count live and store no traffic.** `tcpdump` hands each frame of the LAN mirror to the counters in memory. Only counts are written.

- **Why not a stored capture:** `elf_http` and the Mirai protocol need the first bytes of a connection. DET-01 zeroes them for good reason. Live
  counting needs them for a moment only and keeps nothing.
- **Why not heqk first:** two of the five rules are not in it, and it has no presence count. A second stage on a heqk device can check that the
  kernel gives the same alerts.
- **New work, all in `tools/neuro-research`:**
  1. A runner that starts the four counters each day at 04:00 local time and stops them cleanly. State is lost once a day; a window across 04:00 is not seen.
  2. A **shadow meter for IPv6**: what rule 118 would say if it counted IPv6 bytes, per hardware address. Reported, no gate.
  3. Presence per device in 10-minute slots, with a slot across two files counted once (the fault of doc 115).
  4. A count of frames lost by `tcpdump`. A day with more than 1% lost is left out and named.
  5. A load test on the Mac with made-up traffic at the line rate, before anything touches a router.

## 4. Privacy

- **Consent:** the operator, and every adult who lives there, agrees before the start. Guests use a network that is not mirrored, or their devices are left out.
- **Devices are numbers.** Hardware addresses are hashed with a random key that stays in the memory of the capture host for the study. The
  operator gives each number a type (phone, computer, camera, console); no name.
- **Never written:** payload, DNS names, web addresses, outside addresses, times finer than the 10-minute slot.
- **On the capture host only, for the alert question of §5:** rule, device number, time slot, port and size. Deleted when the study ends.
- **In the tree:** counts per rule and device type. No line for a single day of a single person.
- **Stop at any time.** Anyone in the home can end it; the counts of their devices are then deleted.

## 5. What counts as a false alert

One alert is one device on one local day, for each rule. For each one the operator answers within a day, before seeing totals:

| Answer | Counted as |
|---|---|
| expected (I know what this was) | false |
| unknown | false, and listed as unknown |
| unwanted (something I would stop) | not false, and looked at first |

- An answer that points to a real compromise **ends the study for that device**. Help comes before measurement.
- **Test traffic of our own is not household traffic.** The Mac that runs these sessions, the bench CM5, the Pi and the router's own polls are listed before
  the start and reported apart. DET-01 already met this: a bench script's SSH polls set off a rule.

## 6. Gates

| Gate | Pass when |
|---|---|
| **F1 to F5** | for each of the five rules: at most 0.14 false alerts per device and 24 h |
| F6 (reported) | the 95% upper limit of each rate, alerts per device type, share of answers "expected" and "unknown" |
| F7 (reported) | IPv6: what the shadow meter would have alerted, and the share of upload bytes that went over IPv6 |

- **Enough data:** at least 100 full device-days, at least 3 computers or consoles and 3 phones. Otherwise the result is reported without a verdict.
- **What 14 days can show:** with 10 devices present all day, 140 device-days. The bar then allows 19 alerts; with 12 or fewer, the 95% upper limit is
  below the bar as well. Alerts of one device are not independent, so this is the best case.
- **Rule 117 is tested** only if household devices make connections to each other on its six ports. The operator is asked not to create any for the study.
- **One look.** Daily, only health is read: running, frames lost, disk. Totals are opened once, after day 14. No limit of any rule is changed on this data.
- **Holds for:** this home. One household is not a rate for homes.

## 7. Prediction

Rule 118 is the one most likely to fail (about 50%), through photo backups and camera uploads. `slow` passes (75%), unless somebody shares files.
117 is most likely not tested (60%). `elf_http` and the Mirai protocol pass (90% each).

## 8. Decisions for the operator

1. **Whose home, and who agrees.** The plan assumes the household of DET-01, where a mirror exists.
2. **Where it runs.** The mirror is on fortress001, which is HomePods' box and the home's router. A program there needs the operator's yes and HomePods'
   agreement on load and time. Without it: a second small computer on a mirror port.
3. **An optional first step without new capture:** HomePods could run `bulk` once on the stored DET-01 day. That tells whether its two uploads came from one
   device, and how many devices were present. It reads household data again, so it needs its own yes.
4. **When.** After HomePods' 24-hour run, and not while the network is being rebuilt.

Before a start this plan is reviewed by intel-data, the tools are written and tested on made-up traffic, and their hashes are recorded here.
