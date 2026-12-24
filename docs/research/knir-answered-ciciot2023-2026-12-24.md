<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Result: on CICIoT2023 a joined name is right in 98 of 100 joins; 850 stays (2026-12-24)

**This is the run of Addendum A of
[`knir-joined-confidence-household-preregistration-2026-12-24.md`](knir-joined-confidence-household-preregistration-2026-12-24.md).
Run once by the Neuro session on the archive it holds; figures:
[`knir-answered-ciciot2023-2026-12-24.json`](knir-answered-ciciot2023-2026-12-24.json).**

By the rule fixed in advance (edge precision rounded down to 50, never above 850) the value for a joined
`answered` edge is **850: no change**. The measurement does not support lowering it.

**Spent data, not a holdout.** Docs 94 and 99 read these four captures for the kernel's detectors. This
read them for names only. Nothing was trained or tuned, and one setting was run.

## The run

| | |
|---|---|
| Data | CICIoT2023 (University of New Brunswick, 2023), `Benign_Final/BenignTraffic{,1,2,3}.pcap`, 7.0 GB, 11,102,705 packets |
| How read | streamed from the sealed `PCAP.zip` (261,433,234,301 bytes, matches the seal), CRC checked per member, nothing extracted (`zip_stream_dir.py`, Neuro) |
| Tool | `tools/neuro-research/answered_truth.py` at `0a3c283e8`, `--auto-devices`, self-test PASS |
| When | 2026-12-24, 12:56:53Z to 13:04:17Z, exit 0 |

## The figures

| | CICIoT2023 (2023) | UNSW recording (2016) |
|---|---|---|
| Connections that said a name | 35,805 | 55,921 |
| Connection precision | 0.9992 (27 wrong) | 0.974 |
| Joins judged | 857 | 3,666 |
| **Edge precision** | **0.9825** (842 of 857) | 0.917 |
| Lowest device with 20 or more joins | 0.915 (107 of 117) | 0.711 |
| Devices with a judged join | 27 of 48 found | 20 of 30 |

- By source, per connection: TLS server name 18,789 right, 26 wrong; HTTP Host 16,967 right, 1 wrong.
- 24 of the 27 devices were right on every join. The three that were not: 14 of 18, 143 of 144, 107 of 117.
- The errors are the same two kinds as on UNSW, and few: another name of one owner (`youtube.com` against
  `google.com`, `media-amazon.com` against `ssl-images-amazon.com`, `icloud.com` against `apple.com`) and
  a delivery network's name (`akamaiedge.net`, `apple-dns.net`).
- The 4,096-entry answer memory lost 655 entries early; with a memory of no size limit 2 more connections
  match. It does not change the figure.
- The tool printed 950 as its own proposal; the addendum's cap makes it 850.

## What it says and what it does not

- **Lab IoT devices are where the join is right**, on 2023 traffic as on 2016 traffic (UNSW's IoT devices:
  96 of 96). A device that talks to its own vendor's names has few shared addresses to confuse.
- **It says nothing about a person's phone or laptop.** UNSW's laptop was at 0.711 and one phone session on
  the bench gave 0.81 per connection. This dataset has no such device in normal use. The addendum said so
  before the run, and the cap at 850 is there for it.
- **Half the TLS hellos carry no server name** here (20,478 of 39,312), so much of this lab's TLS cannot be
  judged at all, and on the product those connections are exactly the ones that get a joined edge.
- 48 devices found by `--auto-devices` against 110 in the paper's table (70 with a MAC, `tools/intel-data`
  seal record): not every device was active in the benign captures, and the list was not used.
- Captures of hours: the 24 h answer memory never ages out.

## Where this leaves the value

- **Joined name: 850.** Two public datasets put the join at 0.92 and 0.98 per edge, and the one device class
  where it is worse (personal devices on shared front ends) is the class where the feed now reads the name
  from the connection itself (TLS, QUIC, HTTP) and writes no joined edge when it has one.
- The question is closed until there is public data with personal devices and full packets. Nothing is to
  be collected from a private machine for it (operator, 2026-12-24).
