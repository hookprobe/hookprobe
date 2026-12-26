# Source audit

Static review at `8aa47b83f`, 2026-12-24. The register with full detail is [findings.json](findings.json).
Every item here comes from **source analysis**; none has been reproduced in QEMU or on metal yet.

## Confirmed in source

| ID | Severity | Title | Key location | Priority |
|---|---|---|---|---|
| F-01 | High | HBoot EL2 mailbox proxy checks only the first property tag (OTP read/burn, RTC guard bypass, double fetch under SMP) | `hboot/src/mailbox.rs:161-202` | P0 |
| F-03 | High | IPv6 forwarding skips device policy, SOAR isolation and holds | `kernel/src/apcore.rs:1453-1564` vs `:359-379` | P1 |
| F-11 | Medium | A wired LAN host can take over a Wi-Fi station's identity: the audit F5 port check exists only behind the bench `lanbridge` feature | `main.rs:5993-5997`; `dhcpd.rs:162-208`; `nat.rs:238-243` | P1 |
| F-02 | Medium | Seal keys not bound to the boot measurement against other signed kernels (raw SRK handed over; SVN 1 everywhere) | `hboot/src/main.rs:430-445`; `kernel/src/seal.rs:104-110` | P1 |
| F-04 | Medium | A quarantined device keeps UDP/53 to any destination; Shield passes what it cannot parse | `apcore.rs:369-373`; `shield.rs:896-903` | P1 |
| F-05 | Medium | NAT mapping hash floodable by one client (strong indication: an offline model proves the clustering) | `arch-aarch64/src/nat.rs:121-158` | P1 |
| F-06 | Low | The global login-failure budget locks out the owner | `kernel/src/mcauth.rs:162-185` | P2 |
| F-07 | Low | No reboot-loop limiter for panics and kernel faults | `kernel/src/rtwdog.rs:204-206` | P2 |
| F-09 | Medium | Rule 126 misses a blocked name whose SNI exceeds 64 characters (head kept, suffix lost; Shield matches suffixes) | `tlshello.rs:148-197`; `ja4.rs:248-256` | P1 |
| F-10 | Low | Shield fails open on crafted DNS: fragmented UDP and split/pipelined TCP queries (resolvers accept them) | `shield.rs:880-899,936-956` | P2 |
| F-14 | Medium | Shield does not cover DNS over IPv6: `client6` never calls it, contrary to ADR 0052 D1 | `apcore.rs` (`client6`), `shield.rs` (`on_client_frame`) | P1 |
| F-08 | Low | Mission Control TCP sequence numbers and DNS/DHCP IDs predictable: smoltcp sPCG32 state recovered offline from two outputs in ~10–16 s | `smoltcp-0.13.1/src/rand.rs`; `socket/tcp.rs:1060` | P2 |

## Hypotheses reported, not yet proven

| ID | Question | How to settle it |
|---|---|---|
| H-05 | Does station ARP fed to the Mission Control node (no lease check) poison or churn its 8-entry neighbour cache? | QEMU |
| H-10 | Does a ClientHello split over two TCP segments (post-quantum key share + random extension order) hide the SNI from rule 126? | Host replay of real browser hellos |
| H-07 | Can an EL0 excursion server corrupt tid-0 scheduler state via `SYS_TASK_EXIT`? | QEMU EL0 fixture |

## Still to verify

Ordered by expected value.

1. **Rule 126 evasion:**
   - SNI truncated to 64 bytes after filtering (`tlshello.rs:139-156`) while Shield decides on the full name;
   - a ClientHello split across segments or records is never seen (`packet.rs:510-523`).
2. **Shield fail-open parses:**
   - compression pointer or QDCOUNT ≠ 1 (`dnswire.rs:13-16`);
   - IP-fragmented queries (`shield.rs:880`);
   - DNS over TCP with the length prefix split from the query;
   - DoQ (UDP 853);
   - no Shield on IPv6 (checked against ADR 0052 on 2026-12-26: now F-14).

   Some of these may be accepted design (Shield is not a firewall). Each must be checked against the Shield ADRs before being called a finding.
3. **Wired `eth1` sharing the Wi-Fi lease table** without a port/MAC ownership check (`main.rs:5994`, `dhcpd.rs:163`): MAC/IP takeover across ports, forged DHCPRELEASE, pool exhaustion.
4. **Trust-chain items** in [trust-chain.md](trust-chain.md) that are not yet findings: dev-key trust root (partly known, ADR 0046), anchor-record replay, plaintext :80 login when TLS is unavailable, the public software attestation key on blank-OTP units.
5. **Detector evasion through alias-reset meters** (`ratelimit.rs:37-83`).

## Memory safety, in brief

- `unsafe` counts: kernel/src 1669, arch-aarch64 1097, hal 8, el0-* 139.
- About 916 `static mut` globals.
- Packet-facing `unsafe` is mostly single-core `static mut` state, not pointer arithmetic.
- Worker cores never run kernel code (`smp.rs:8`), so packet tables stay single-threaded on core 0. The one SMP-relevant issue found is the F-01 double fetch.
- The EL0→kernel boundary (shared pages and rings, `el0srv.rs`, `hal/src/el0ring.rs:155`) consistently re-reads and clamps lengths.
- Packet-reachable `unwrap`/`expect`: none found apart from length-checked fixed-size conversions.
- The panic surface left over is the parsers that are **not fuzzed** (table in [attack-surface.md](attack-surface.md)).

**Known items, not re-reported:**
- B-4, the JIT RW alias, OOM being kernel-fatal, and the 64 GiB no-IOMMU DMA window ([SECURITY_AUDIT](../../../../os/kernel/SECURITY_AUDIT.md));
- A1 (capabilities asserted, not enforced on the CM5 excursion path) and A12 (bump heap) (`HEQK_REMEDIATION_PLAN.md`);
- everything closed in [pi4-assessment](../../pi4-assessment.md).

The boot stack has no guard page and only a 5-second canary report (`linker-cm5.ld:34-36`). Its
high-water mark under adversarial traffic is a proposed measurement, not a finding.
