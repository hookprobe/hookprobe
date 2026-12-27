<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 126: Does its upload give a relay away? (2026-12-27)

- **Status:** plan. Nothing is built, no relay has run, no upload was counted.
- **Why:** a hijacked TV box that rents out the line (Kimwolf, doc 119 §2) is found by none of our rules. Doc 125 showed that the number of places cannot find it, because a normal
  TV talks to as many.
- **Idea:** a TV mostly receives. A relay must send on to its operator what it fetched for a stranger, so it uploads about as much as it downloads.

## 1. What is known

Published totals of one relay on two paid services ([Barnes and Vezich Tamayo](https://www.scs.stanford.edu/26wi-cs244c/proj/residential_proxy.pdf), table A2; doc 124 §1):

| Service | MB an hour | New connections an hour, computed | KB a connection, computed |
|---|---|---|---|
| Honeygain | 112 | 916 | 122 |
| PacketStream | 17 | 431 | 39 |

The paper does not give upload and download apart. **Assumption:** the total holds both legs, fetching and sending on. Then half is upload: **about 56 and 8.4 MB an hour, 1,345 and 203 MB
a day.** If the total holds one leg only, the upload is twice that. The smaller figures are used here.

Rule 118 does not see this: it needs 50 MB in a minute, or 100 MB in 15 minutes to one address.

## 2. Two measurements

**Part 1, the lab relay: is the assumption right?** Three containers in the lab virtual machine on this Mac, on an internal network without a way out:

| Container | Role |
|---|---|
| shops | our own small web pages behind 50 addresses, 5 to 500 KB each |
| box | the relay: a short Python program of ours. It calls the operator, takes orders through that one connection, fetches pages and sends them back |
| operator | gives the orders, at the rate and size of the two services |

- **What it is not:** no real proxy service, no malware, no stranger's traffic, no contact with the home network or the internet, nothing downloaded. Python and tcpdump are in the lab image already.
- Two runs of 60 minutes, one for each service, side by side. Recorded at the box.
- **Read from it:** upload divided by download; the share of the upload that goes to the one operator address; how the upload spreads over minutes. **Not** read from it: how much
  a real relay carries. That comes from §1 only.
- **Pass:** upload is 80% to 125% of download in both runs. Otherwise §1's halves are replaced by the measured share before part 2 is judged.

**Part 2, normal TVs: how much do they upload?** The five development files of doc 125 (Sony twice, Hisense, TCL non ACR, Fire). They were read for places and names, not for upload. The six
sealed files stay closed.

## 3. The count on the TVs

- One TV for each file, both network ports together, repeated rows once, 14 bytes taken off, as in doc 125 §8. Only traffic with outside addresses.
- **Only packets above 100 bytes count,** in both directions. A TV that streams sends millions of small receipts (TCP acknowledgements), and these are no upload of content.
- Two readings, each in 1 hour and in 24 hours (full windows, 18 of 24 hours):
  - **U:** upload in all;
  - **O:** upload to the one outside address that got most, because a relay sends everything to its operator.
- Also printed, no gate: upload divided by download, and in which hours the highest readings fall.

## 4. Limits and what makes them useful, fixed now

- **Limit:** twice the highest reading of any of the five TVs.
- **Useful for a service** if the limit is at most half of what that service uploads:

| | 1 hour | 24 hours |
|---|---|---|
| Honeygain | 28 MB | 672 MB |
| PacketStream | 4.2 MB | 101 MB |

- A reading and window that is useful for neither is dropped. If all are dropped, the idea fails and nothing more is read.
- **Choice:** useful for both services before one; then 24 hours before 1 hour, because relays work in bursts; then O before U.
- **Mixed check:** the lab relay's minutes, scaled to each service, are added to each TV's own minutes. The chosen limit must be passed on every full day of every TV for the service it claims. This
  is arithmetic with a normal TV and a made-up relay, not a detection rate.
- Only then a test on the six sealed TVs, with its own commit, the bar of 0.14 alerts per device-day and at least 21.4 days, agreed with the intel-data session first.

**Predictions:** part 1 passes (90%). A limit useful for Honeygain exists (65%), one for PacketStream does not (75%): TVs report what is on the screen, and Fire and Google TV send many
statistics.

## 5. What it could not show

- Real relays: their volume, pauses and disguise. One measured node is the only source.
- Devices that upload by nature: cameras, doorbells, a TV with video calls, a games console that streams, backups. The rule would be for TVs and streaming boxes only.
- A relay that carries little, or that spreads its upload over many operators (then O is small and only U is left).
- Homes: the TVs were used by a script.

## 6. Order

1. Review of this plan by the intel-data session, then the operator's yes for the lab run.
2. Tools with self-tests, committed. 3. Part 1. 4. Part 2 on the five files, limits committed. 5. The mixed check. 6. If a limit remains, a separate plan for the six.
