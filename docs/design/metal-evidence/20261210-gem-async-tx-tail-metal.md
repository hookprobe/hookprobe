# GEM async TX: the last frame of a burst left late — 2026-12-10

**Found by:** the audit F4 metal row (IPv4 fragments through the NAT). The AP forwarded every fragment
(`frag_fwd` equal to the expected total, no drops), yet only about half of the fragmented UDP echoes came back
and `ping -s 3000` had a bimodal round trip. A capture on the upstream host showed the last outbound fragment
arriving only together with the next packet, up to 3 s later.

**Not an F4 fault.** Unfragmented UDP from a Wi-Fi client shows it on main: a burst of two 1400-byte datagrams
and one 60-byte datagram delivers the third late in 12 of 12 bursts.

**Cause.** `gem::tx_init` runs a second time at uplink bring-up (`uplink.rs`, "re-arm the TX ring right before
our first frame"), after frames were already sent through the asynchronous path. It put the controller's queue
pointer and `TX_SLOT` back to slot 0. `TX_SLOT` is also the async head, but the async tail (`TX_TAIL`) and
in-flight count are separate statics and kept their values. From then on the tail pointed at idle slots (USED set) ahead of the head, so
`reap` counted every new frame complete at once and `service` never saw a frame pending. A frame armed while
TSR.TGO was still set (the GEM about to stop on the previous frame) got no kick from `send`, and none from
`service`: it left with the next send.

**Diagnostic image** (arm-to-complete timing per slot), same bursts:

| Counter | Value |
| --- | --- |
| frames sent | 420 |
| arm to complete < 1 ms | 263 |
| arm to complete ≥ 1 s | 157 |
| `service` calls | 1,091,701 |
| `service` calls that saw a frame pending | 154 |

**Fix.** `tx_init` resets the async head, tail and in-flight count (`txa::ring_reset`). `service` re-aligns a
tail that differs from the head with nothing in flight, and counts it. The beat prints
`[TXA] … | re-kicked by service=N tail re-aligned=N`; a non-zero second counter means the state diverged again.

**Result** (Pi → CM5 AP → upstream host, 12 bursts per pattern, 1.5 s apart; arrival after the burst's first
datagram, late = more than 50 ms):

| Burst (bytes) | Before: last datagram late | Before: max | After: late | After: max |
| --- | --- | --- | --- | --- |
| 1400, 1400, 60 | 12 of 12 | +3189 ms | 0 of 12 | +2 ms |
| 60, 60, 60 | 0 of 12 | +0 ms | 0 of 12 | +1 ms |
| 1400, 60 | 7 of 12 | +3081 ms | 0 of 12 | +0 ms |
| 1400 × 4, 60 | 9 of 12 | +1530 ms | 0 of 12 | +3 ms |

After the fix: 527 frames, `re-kicked by service=52`, `tail re-aligned=0`, no resync, no drop.

**Scope.** `gem-async-tx` is in the shipping line since 2026-12-04, so every image since then had this on the
end0 WAN. Bulk TCP hid it (the next segment or ACK flushed the held frame); it cost interactive and
request/response traffic whose last frame follows larger ones.
