<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rid-ingest

The Layer-1 front end: from what a Bluetooth controller and a Wi-Fi chip report while
scanning, to Remote ID evidence. Receive-only. See the workspace [README](../README.md) for
scope, verification status and boundaries.

| Module | Input | Output |
|---|---|---|
| `hci` | An HCI LE Meta event (legacy or extended advertising report) | Each report's address, RSSI, PHY, advertising set and data; `ExtAssembler` joins a fragmented extended report |
| `escan` | A Broadcom FullMAC scan result (`brcmf_escan_result_le`) | The BSS's BSSID, chanspec, RSSI and information elements; by a function of its own, the network name |
| `nan` | A Wi-Fi NAN service discovery frame (an action frame) | The sender and the Remote ID service info |
| `track` | Remote ID payloads keyed by transmitter | One merged `RfEvidence` per transmitter, in a fixed-size table |
| `Ingest` | Any of these events | Calls back with the merged track |
| `replay` (feature `replay`) | — | A fixed sequence of 13 made-up events with the track each must yield, for a bench row |

A legacy Bluetooth advertisement carries one 25-byte Remote ID message, so the identifier and
the position arrive in separate advertisements. `track` joins them: the newest value wins, a
lost position fix does not erase the last position, entries expire, and the oldest entry is
replaced when the table is full.

Two more things arrive in pieces and are joined here:

- **A long advertisement.** A controller reports a Bluetooth 5 advertisement that does not
  fit one report as several, each but the last marked "more to come". `ExtAssembler` joins
  up to four such advertisements at the same time, each keyed by address and advertising
  set, so fragments of different advertisers may be interleaved. See
  [Limits on a sender](#limits-on-a-sender) for what it drops.
- **Authentication pages.** A signature is sent as up to 16 Authentication messages. `track`
  joins them per transmitter and reports where the set stands. **Nothing is verified.** The
  joined bytes stay in the table, are not copied into the evidence, and go when the entry
  expires. A page that arrives before any identifier or position creates no entry. It
  waits apart from the table, for at most four transmitters and as long as an entry
  lives, and is in the first track of its sender. A sender of pages alone therefore
  costs no followed transmitter its entry; five of them cost one of the five its pages.

**Called by the kernel in a bench build only.** With the feature `ridtap`, which the shipping
image refuses, `os/kernel/el0-ridtap` runs `Ingest<16>` on one scan event per call and answers
with counts. That has run in QEMU on the events of `replay`, not on a CM5. The layouts are the
ones heqk's CYW43455 drivers already read on CM5, checked against Linux `hci.h` and brcmfmac `fwil_types.h`. The extended report's
status bits and the way a host joins fragments follow Zephyr's `hci_types.h` and host
`scan.c` (Apache-2.0); no code from them is here. Only inputs built from those layouts have
been parsed — no capture from a real controller, chip or aircraft.

## Limits on a sender

The joiner reads bytes from the air, so no sender may be able to hold it. An advertisement
being joined is given up, and counted, when:

| Limit | Value | Counter |
|---|---|---|
| Its next fragment is late | 200 ms | `timed_out` |
| It takes too long from its first fragment, however fast the fragments come | 1 s | `timed_out` |
| It has too many fragments | 32 | `too_long` |
| It is too long | 512 bytes | `too_long` |
| The controller truncated it | — | `truncated` |
| Four are being joined and another starts: the one begun longest ago goes | 4 | `evicted` |

The five values are chosen here, not taken from a specification. Whatever is given up is
dropped to its end: the advertiser is remembered (up to eight of them) until its last
fragment has gone by, so that fragment is not handed on as if it were a whole
advertisement. A report that was never fragmented, from an advertiser that is not being
dropped, always passes.

A randomised test sends fragments from six senders in random order, 300 000 reports, and
checks that whatever comes out is exactly one whole advertisement, never part of one.

What the joiner cannot do:

- **Tell two senders with one address apart.** The key is what the report says. A sender
  using another's address and advertising set can spoil that one's fragmented
  advertisements. A legacy advertisement does not pass through the joiner.
- **Recognise a first fragment.** Nothing in a report marks one. If the first report heard
  from an advertiser is the middle of an advertisement, or the controller loses a last
  fragment and the next advertisement comes within 200 ms, what is joined is wrong at one
  end. It is then parsed as advertising data like any other and normally fails to parse.
- **Serve everyone under a flood.** A sender with many addresses can make other senders'
  fragmented advertisements lose their place (`evicted`), and can fill the list of
  advertisers being dropped, after which the end of a dropped advertisement can pass
  (`forgotten`). Both are counted and memory never grows.

## What the kernel hands over

`Ingest` wants the bytes as heqk's drivers already receive them, one call per event, in the
order they arrived. It keeps no reference to the buffer after the call returns.

| Source | Call | Bytes |
|---|---|---|
| Bluetooth | `on_hci_event(event, rx_time_us, sink)` | One HCI event, starting at the event code: `0x3E`, parameter length, subevent, report count, then the reports. No packet-type byte in front. At most 257 bytes. The reports of one event stay together, as the controller batched them |
| Wi-Fi | `on_escan_result(result, rx_time_us, sink)` | One `brcmf_escan_result_le`: the payload of a partial scan-result event after the event header. Only the bytes that were received. The first BSS of a result is read |
| Wi-Fi NAN | `on_nan_action_frame(frame, rx_time_us, sink)` | One received management frame, 24-byte header first, no radio header in front. Or `on_nan_action_body(sa, body, …)` if the driver gets the sender and the action body apart. **No heqk driver delivers these today** |

- **Order matters for Bluetooth.** Fragments are joined across events, so events must come
  in the controller's order and none may be skipped silently. If the queue between driver
  and ingest overflows, drop whole events; the joiner's limits then clean up.
- **`rx_time_us`** is one monotonic clock for both sources. It goes into the evidence and
  drives the limits above and the expiry of tracks. A step backwards does no harm.
- **Events that are not advertising reports** return 0, so the driver may filter or not.
- **Work per call** is bounded by the event's own length and by fixed tables: at most 255
  bytes copied per report, a scan of 4 + 8 joiner entries and of the `N` track entries, and
  at most nine 25-byte messages decoded. No allocation and no loop bounded by anything
  else in the input.
- **Size:** `Ingest<16>` is about 12.4 kB, of which the joiner is 2.4 kB (64-bit host
  build).
- **Time on the CM5: not measured.** On the development host a two-fragment advertisement
  with a nine-message pack took about 70 ns per event. That is a laptop figure and says
  nothing about the CM5; it has to be measured there before a queue is sized from it.

## Replaying before a radio is involved

With the `replay` feature the crate carries `replay::STEPS`: 13 events for the three entry
points, each with its time and the tracks it must yield, and `replay::run`, which feeds
them to an `Ingest` and reports the first step that differs. It covers a legacy identifier
and position joined into one track, a fragmented long-range message pack with a whole
report from another sender between its fragments, two authentication pages, a truncated
advertisement, a beacon, a NAN frame, and six events that must yield nothing.

A bench row can push the same bytes through the path from driver to ingest and compare. A
lost event, two events out of order, a table too small and one flipped bit are each
noticed; the crate's tests check that.

**The bytes are made up**, built from the layouts by the test builders, and a test fails
if the constants drift from what the builders give. Passing the replay shows that bytes
arrive whole and in order. It says nothing about a real controller, chip or aircraft.

## What a Wi-Fi scan does and does not receive

- **Beacon transport: a passive scan is enough.** The Remote ID payload is in a
  vendor-specific element of the beacon, and a scan result carries the beacon's elements.
  Nothing needs to be sent.
- **How long to stay on a channel.** The reference library's comparison table says a
  beacon transmitter on any channel other than 6 (2.4 GHz) or 149 (5 GHz) must send five
  times a second, and gives the transmission interval otherwise as one second or more. So
  a stay under 200 ms on a channel can miss a transmitter there on that pass, and on
  channels 6 and 149 a stay under a second can.
- **NAN transport: a scan does not deliver it, however long it stays.** The reference
  library sends the payload in a NAN service discovery frame, which is a public action
  frame (category `0x04`, action `0x09`, type `0x13`), not a beacon. A scan result lists
  access points from beacons and probe responses. Receiving NAN needs the chip to hand up
  received action frames while tuned to channel 6 or 149. Whether the CYW43455 firmware
  can do that in a mode heqk uses is not known here. The reading is built (`nan`): it
  checks that the frame is an action frame to the NAN network address, walks the
  attributes to the Remote ID service descriptor and hands its service info to the
  decoder. It accepts only the service-control value the reference library sends
  (`0x10`); with other values the descriptor may hold more fields, whose layout is not in
  the source it was written from.

Source for the last two: `opendroneid-core-c` (Apache-2.0), `README.md` comparison table,
`libopendroneid/odid_wifi.h` and `libopendroneid/wifi.c`, read 2026-12-24. No code from it
is here. Not checked against the ASTM, ASD-STAN or Wi-Fi Aware texts.
