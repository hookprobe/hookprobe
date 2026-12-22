<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Result: an `answered` edge names what the device meant in 92 of 100 joins (2026-12-22)

**This is the run of
[`knir-answered-confidence-preregistration-2026-12-22.md`](knir-answered-confidence-preregistration-2026-12-22.md),
committed before it, on the 20-day development recording. Tool:
`tools/neuro-research/answered_truth.py`. Full figures:
[`knir-answered-confidence-results-2026-12-22.json`](knir-answered-confidence-results-2026-12-22.json).**

By the pre-registered rule, the value proposed for the `answered` edge kind is **900 per mille**, in place
of the unmeasured 600. It is a proposal to HomePods and the operator. Read the limits before taking it: the
pooled figure hides one laptop at 0.71, and the recording is from 2016.

## The figures

| | |
|---|---|
| Connections that said a name (TLS server name or HTTP Host) | 55,921 |
| of them with a joined name | 55,846 (75 had none) |
| **Connection precision** (matches / judged) | **0.974** (54,385 of 55,846) |
| Joins judged (device, address, joined name) | 3,666 |
| **Edge precision** (correct joins / judged joins) | **0.917** (3,361 of 3,666) |
| Proposed value (rounded down to 50) | **900** |
| Lowest device with 20 or more joins | **0.711** (a MacBook, 539 of 758) |
| Devices with at least one judged join | 20 of the 30 listed MAC addresses |

- By source, per connection: TLS 0.961 (23,751 of 24,712), HTTP 0.984 (30,634 of 31,134).
- The 4,096-entry answer memory gives exactly the counts an unlimited one gives. It lost 3,638 entries
  before their 24 hours, and none of them was needed by a connection that said a name.
- The join almost always has a name: 75 of 55,921 named connections found none.

## What the errors are

The 25 most frequent mismatches are in the JSON. They are of two kinds:

- **A delivery network's own name in place of the site's.** Joined `akadns.net`, `akamaiedge.net`,
  `akamai.net`, `cloudfront.net`, `amazonaws.com`, `apple-dns.net`, `phicdn.net`, `s-msedge.net`; the
  device said `live.com`, `office.net`, `apple.com`, `mozilla.net`, `jamfcloud.com`, `icloud.com`,
  `digicert.com`, `skype.com`. The device asked for both names, both answers carried the address, and the
  memory keeps one name per (device, address): the latest.
- **Two names of one owner on one front end.** `google.com` against `google.com.au`, `gstatic.com`,
  `ytimg.com`, `google-analytics.com`; `outlook.com` against `office365.com`; `bbci.co.uk` against
  `bbc.co.uk`.

Neither kind is a false fact. The DNS answer did carry that address for that name, so "this name was
answered with this address" is true in every case. What is wrong in 8 of 100 joins is the reading "the
device's connection to this address was to this name".

## By device, which was not a pre-registered split

The per-device figures were pre-registered; grouping them was not, so this is description only.

| Devices | Judged joins | Correct |
|---|---|---|
| 13 IoT devices | 96 | 96 (1.000) |
| 7 phones, tablets and laptops | 3,570 | 3,265 (0.915) |
| of those, the MacBook | 758 | 539 (0.711) |
| an iPhone | 23 | 17 (0.739) |

The pooled figure is the personal devices' figure: they hold 97 % of the judged joins. The IoT devices
were right every time, on 96 joins, which is too few to carry a claim of its own.

## Limits

Those of the pre-registration, and what the run adds:

- **Only connections that say a name** (TLS with a server name, HTTP with a host name): 55,921 of 259,916
  TCP connections. Of 154,180 flows whose first data packet was seen, 27,865 began with a ClientHello
  (3,083 without a server name), 107,362 with an HTTP request (76,223 of those with no usable host name:
  absent, or an address, as LAN devices send), and 18,953 with something else. UDP is not judged.
- **2016, 29 devices, one lab.** Shared front ends are what makes the join wrong, and they are far more
  common now. The laptop at 0.71 is the nearest thing in this recording to a present-day device. A value
  of 900 is what this recording gives; it is likely high for a modern household.
- One recording, looked at once for this question. The primary recording is the same vintage and would not
  answer the modern-traffic doubt.
- The tool's counter `http_no_host` counts an absent Host and an address as Host together.

## What follows

- **For the table (HomePods, KN-5):** 900 is the pre-registered answer. A more careful choice the figures
  support is to keep `answered` **below** the observed kinds, since it is the only kind that is a join:
  HomePods proposed 950 for TCP and 900 for UDP, so 900 ties it with UDP. The operator decides.
- **A way to make the join better, not measured here:** the kernel already reads the server name of a
  ClientHello and of a QUIC Initial (D7). Where a connection says its name, the edge could be written from
  that name and the DNS join used only where it does not. That would remove the errors above on exactly the
  connections where they were measured. It is a design change to the feed, so it is HomePods' to weigh.
