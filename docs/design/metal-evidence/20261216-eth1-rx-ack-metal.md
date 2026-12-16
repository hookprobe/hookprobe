# Wired-port receive fix (bench feature `eth1-rx-ack`) on CM5 metal — 2026-12-16

**What was tested.** The bench feature `eth1-rx-ack`: the RTL8111H driver (`arch-aarch64/src/rtl8111.rs`) now
acknowledges the latched receive-overrun bits in the interrupt status register (ISR 0x3E, write-1-to-clear: 0x0010
receive descriptors unavailable, 0x0040 receive FIFO overflow) when the receive ring is found drained. Before, the
driver was polled (IMR = 0) and never wrote ISR, and an overrun stopped reception for good (finding below). The feature
is enabled by bench `lanbridge` and is **not** in `tools/ci/shipping-features.txt`; `tools/ci/shipping_guard.py` forbids
it. This record is the evidence a decision needs. It does not decide it.

**Board.** The bench CM5 (eMMC, RTL8111H on PCIe RC1, CYW43455). One wired client (a fortress NIC in its own network
namespace) on the RTL8111H port, with an upstream server reached through the CM5's NAT and WAN. One Wi-Fi station.

## Image

| Build | Delivered by | Image |
| --- | --- | --- |
| `eth1diag-f5cb3ab4e` = shipping features + `lanbridge` (which turns on `eth1-rx-ack`) + `httplens` | OTA, trial then commit | `heqk8.img` sha256 `e017a3558844fdcb…`, 5,088,120 B; signed payload sha256 `27e2b2c513563758…` (the OTA digest) |

Shipping payload, same tree with and without this change: flat sha256 `68503799491affa0…`, 2,781,272 B, both times;
HBoot equal to the pin. The new code sits at the ends of its files, so the shipping build's line numbers do not move.

Each AP beat prints `[ETH1 rx] link= errors= overrun_acked= fifo_acked= isr= head= sw_owned= cr= rms=` (bench only).

## Rows

Two passes, each with the same rows: boot 1 (07:27–07:32Z) and after one IN1 cold power cycle (07:35–07:41Z). The
Wi-Fi station pinged the gateway through rows R3–R8 of each pass.

| # | Row | Boot 1 | After cold boot |
| --- | --- | --- | --- |
| R1 | DHCP lease, gateway answers | **PASS** (lease, 3/3) | **PASS** |
| R2 | ICMP 0 / 56 / 1472 B payload with DF; 1473 B refused locally (MTU 1500) | **PASS** 10/10 each | **PASS** |
| R3 | C6: TCP upload 15 s (the row that stalled the port on 2026-12-15) | **PASS** 937 Mb/s, port answers after | **PASS** 937 Mb/s |
| R4 | TCP upload 60 s | **PASS** 931 Mb/s | **PASS** 938 Mb/s |
| R5 | Overrun on purpose: UDP 400 Mb/s up for 10 s | **PASS** — overruns acknowledged (`overrun_acked` 15 → 17), port answers after | **PASS** (45 → 46) |
| R6 | Back-to-back bursts: 5 × (5 s UDP 400 Mb/s, 2 s gap), gateway ping after each | **PASS** 5/5 answered after each burst | **PASS** 5/5 |
| R7 | TCP both ways 15 s, a DHCP renewal and an ARP probe during it | **PASS** 233 / 499 Mb/s, renewal ACK, ARP 3/3 | **PASS** 213 / 507 Mb/s |
| R8 | B3: link down 10 s, then up | **PASS** port answers after | **PASS** |
| W | Wi-Fi station unaffected through R3–R8 | **PASS** 600/600, 0 % loss | **PASS** 600/600 |

Counters stayed sane across both passes: `errors=0`, `rms=2048` (the receive size cap read back equals the buffer),
`cr=0x0c` (RX and TX enabled), and the ring kept moving (`head` advanced, `sw_owned` back to 0 when idle).

UDP at 400 Mb/s offered is received at 100–200 Mb/s: the polled receive path is the limit, the excess is dropped at
the NIC, and the port carries on. That is the point of the row: an overrun no longer stops reception.

**One note, not a failure.** In R7 on boot 1 the wired transmit path refused 742 frames as busy (`nolink/busy=0/740`)
while both directions ran at full rate; TCP retransmitted and the row passed. The cold-boot pass showed 0. TX-ring
back-pressure under full-duplex load is a separate item for later, not part of this fix.

## Finding that led to the fix (2026-12-15)

A 15 s TCP upload from the wired client (`wired-24df62498`, original driver) ran at 181 Mb/s for ~324 MB. Then the
port stopped receiving for good: no frames reached the driver, and a 10 s link down/up did not recover it. Wi-Fi was
unaffected. Only a reboot cleared it. The cause matches a latched receive overrun that the polled driver never cleared.

## What a decision needs (for the operator)

1. This record: rows R1–R8 and W pass on metal, twice, including after a cold boot.
2. Whether to ship it: `eth1-rx-ack` would join the shipping line, which changes the shipping payload hash. That is
   the operator's decision, after the soak rules for the shipping payload.
