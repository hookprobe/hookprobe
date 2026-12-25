# 110: A program arriving over plain HTTP, the sign of a malware download (dev result and pre-registration, 2026-12-25)

**Status: held-out test RUN 2026-12-25, PASS (§8): 25 of 25 HTTP downloads, 0 alerts in 1,053 home device-days.** Dev
result in §3 and §4, pre-registration in §6. No kernel change is asked for here.

**Operator's words** (2026-12-25, Neuro session): "continue training -- check your roadmap what do you have left to do?"
No model training is open: the explainer's data work and G1 are closed (doc 108 §12). The next open row that needs no
new decision was doc 63 §1, "Malware download / dropper: none specific, gap". This doc measures that row. Nothing is
trained.

## 1. Question

After a break-in, most IoT malware fetches its program from a web server over plain HTTP. Can heqk see that moment, and
does an ordinary smart home stay quiet?

## 2. The sign, and what was compared

`tools/neuro-research/bench/dropscan/dropscan.rs` (SHA-256 `a246ea4f892492dab522733b0b964b7de2066392cb73f0df43e3b398e04a684f`) looks at one frame at a time and never puts a
stream together, as a lens with fixed memory would. Doc 63 named the program header and the fetch orders on 2026-12-01, before this look.

| Sign | Meaning |
|---|---|
| **`elf_http`** | the first body bytes of an HTTP reply are a Linux program header: `7f 45 4c 46`, a valid class, byte order and version |
| `script_http` | the first body bytes are `#!` |
| `elf_raw` | a program header at the start of a TCP payload with no HTTP header before it |
| `arch_name` | the requested file is named after a processor (`bot.arm7`, `mips`) |
| `fetch_tool` | the request's User-Agent is wget, curl or BusyBox |
| `fetch_order` | text such as `wget http` or `tftp -g` inside any stream |

`test_dropscan.py`: 11 made-up cases, the day cut and 100,000 damaged frames, PASS.

**Known limits of the sign:** HTTPS is invisible. A reply sent in chunks is missed (the body starts with a length).
A program inside an archive, or one that starts deeper in the body, is missed. TFTP and FTP are not read.

## 3. Attack side (dev)

**Data.** The nine IoT-23 **dev** captures of doc 62, read in full and used many times before. Labels: each capture's
Zeek `conn.log.labeled`, every connection whose label contains `FileDownload`.

| Capture | Labelled downloads | over HTTP | HTTP ones with `elf_http` | the others |
|---|---|---|---|---|
| 42-1 | 6 | 6 | **6** | |
| 44-1 | 11 | 11 | **11** | |
| 48-1 | 11 | 11 | **11** | |
| 49-1 | 15 | 13 | **13** | port 22 (39 KB received) and port 4554 (4 KB received): no sign |
| 52-1 | 12 | 12 | **12** | |
| **All** | **55** | **53** | **53 (100%)** | 2 missed |

The other four captures (1-1, 3-1, 7-1, 60-1) have no labelled download, and `elf_http` found nothing in them.
No existing rule names this event: doc 63 records 0 alerts on 42-1.

**The other signs are weaker.** `arch_name` fires in two captures of five, because the others use random file names.
`fetch_tool` fires in all five, and also on the fetches of scripts. `script_http` fires in one.

## 4. Home side (dev)

**Data.** UNSW-IoTraffic, 27 smart-home devices, each one's first half only (doc 61's `unsw_cut.tsv`). The second half
was not looked at: the scanner drops every frame from the cut day on.

| Measure | Value |
|---|---|
| Devices | 27 |
| Device-days with traffic | 1,049 |
| Frames | 52,205,874 |
| HTTP requests / replies | 385,791 / 462,105 |
| **`elf_http`** | **0 alerts, 0 per device-day** (bar 0.14; 95% upper bound about 0.003) |
| `script_http`, `elf_raw`, `arch_name`, `fetch_order` | 0 each |
| `fetch_tool` | 3 connections on 2 device-days, all one speaker |

"0" is not for lack of web traffic: 462,105 replies were checked.

## 5. What this does and does not show

- On dev data the sign separates completely: every HTTP download of a program is seen, and no home device receives one.
- **The attack side is five captures from one lab, one infected device each and one or two servers each.** 53
  connections are not 53 independent attacks.
- The homes are smart devices only. A Linux computer or a router that fetches a bare program over HTTP would raise it.
- The alert says a program arrived. It does not say it ran, or that it was harmful.
- By doc 63 §2 a class is **covered** only with held-out evidence. §8 has that evidence.

## 6. Held-out test (pre-registered; result in §8)

**Data, none of it read for this question:**
- **Attack:** the packet captures of IoT-23 **35-1** (3.5 GB) and **43-1** (5.9 GB). They are in the test split. Its
  flow labels are spent (doc 31), and today a count of `FileDownload` lines was read from them (12 and 15). Their
  packets were never on this Mac.
- **Home:** the second half of the same 27 UNSW devices. It was used for other rules (docs 61 and 98 to 105), never for
  this one. The devices are the same as in §4, so this tests other months, not other homes.

**Unit.** Attack: one labelled `FileDownload` connection that Zeek marks `service=http`, state `SF`, with at least 1,000
bytes received. Home: one alert per device and day, however many programs arrive.

**Rule under test:** `elf_http` alone, from a public server to a private client, by the script above, unchanged.

| Gate | Pass |
|---|---|
| **P1** | at least 90% of the attack units in 35-1 and 43-1 together show `elf_http` |
| **P2** | at most 0.14 alerts per device-day on the UNSW second half (doc 30's bar) |
| **P3** | no verdict on P1 if fewer than 10 units qualify |

**Overall PASS** needs P1 and P2. One run. A changed script after it is a second look and is disclosed.
The other signs are reported without a gate.

**Two readings fixed before the run (2026-12-25, asked for by intel-data):**
- **Direction.** The gates count hits marked `out` only (private client, public server). `heldout_attack.py` and
  `heldout_home.py` count every direction, so `heldout_direction.py` gives the `out` count from the same files. If the
  two differ, the `out` count decides.
- **Reused ports.** The attack scorer matches on addresses and ports, not on time, so one hit credits every labelled unit
  with the same four values. The number of units that share them is reported as a limit.

**Before it runs** (agreed with intel-data, 2026-12-25):
1. The operator approves the two downloads (9.4 GB, from the dataset's own site) in the Neuro session.
2. Both files are hashed on arrival, before anything reads them. intel-data re-hashes them, records URL, size and
   SHA-256 in `sealed.json`, and then says run.
3. The captures contain real malware programs. They are read as data only: nothing is carved out or executed, and the
   files stay read-only and outside the tree.

**Disclosed:** today's count of `FileDownload` lines read label files under the test-split seal before intel-data was
asked. It is recorded as a look. **The UNSW second half is not sealed;** any result on it must say it is unseen for this
rule only, since docs 61 and 98 to 105 used it.

**Not covered by a PASS:** homes with Linux computers, where a person may download a program by hand.
UNSW has none, and doc 30's M6 field study is where that would be measured.

## 7. If it passes

A request to HomePods for an observe-only rule. The bench web lens (`httplens::tap`) already sees the inbound reply frame
and classifies it, and keeps only the class. The rule needs up to 20 bytes after the blank line, or the first 20 bytes of
the next frame of that flow. No pattern engine, no stored content. The kernel is HomePods'; nothing here asks for the work.

## 8. Held-out result (one run, 2026-12-25, 12:21:06Z to 12:23:06Z)

Operator's words for the download: "ok continue", in answer to "that one is only waiting for your OK on the 9.4 GB
download". intel-data re-hashed both captures, recorded the look and gave the go before the run. No crash, no rerun.
Scripts and both readings of §6 were pushed first (`37b1bde81`). Output SHA-256 `e11584db…0365`.

| Gate | Result | |
|---|---|---|
| **P3** at least 10 units | 25 (35-1: 11, 43-1: 14) | met |
| **P1** at least 90% show `elf_http` | **25 of 25**; `out` hits only: 25 of 25 | **PASS** |
| **P2** at most 0.14 alerts per device-day | **0** in 1,053 device-days, 371,127 replies; `out` only: 0 | **PASS** |

**Overall: PASS.**

- **Units that share addresses and ports:** 0.
- **Labelled downloads that were not units, both missed:** one on port 23 (8 KB) and one on port 22 (121 KB). Neither
  is HTTP. With dev, 4 of 82 labelled downloads did not use HTTP, and the sign saw none of them.
- **The other signs** (no gate): `arch_name` fires in 43-1 only. `fetch_tool` fires in both, and on 11 home device-days,
  all the same speaker as in §4. The rest: 0 at home.

**What it does not show:**
- The attack captures are the same lab's as the dev ones, one infected device each. 25 connections are two infections.
  Another lab or newer malware is untested.
- The UNSW second half is unseen for this rule only: docs 61 and 98 to 105 used it. The 27 devices are the same as in §4.
- No home had a Linux computer. HTTPS, chunked replies, archives, FTP and TFTP stay unseen (§2).

35-1 and 43-1 are now spent for this rule.
