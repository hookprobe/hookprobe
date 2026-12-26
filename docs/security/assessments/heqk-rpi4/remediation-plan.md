# heqk Pi 4 assessment: remediation plan

Generated from `findings.json`. Fix order follows the kernel session's queue as of 2026-12-25. Nothing here has been run on the CM5; the bench unit is down (see `assessment-log.md`).

| ID | Severity | Priority | Fix | Fix PR / status | Regression test |
|---|---|---|---|---|---|
| F01 | High | P0 | Copy the request into an EL2-private buffer; walk every tag with each size bounded by n and require the end tag; require each tag to be allowlisted with its argument checks (RTC register 0); run the transaction on the copy; copy the response back. This changes HBoot's pinned bytes, so it ships by reflash (operator decision). | #2878 (merged as c8e819f9c); Merged 2026-12-25; HBoot pin changed; CM5 check of the new boot loader still owed | Host unit test of the tag walker: a single allowed tag passes; allowed+OTP, allowed+SET_USER_OTP, allowed+SET_RTC_REG(reg 2), a missing end tag, and an oversized size field are each refused. A metal self-test with a two-tag read-only buffer expects refusal code 2. |
| F03 | High | P1 | In client6, before WAN forwarding, call devpolicy::check(smac, Dest::Internet), treating DNS to the AP and ICMPv6 ND/RS as Infra. Add a v6 row to P-apcore and to the separation matrix. | #2874 (merged as 4f02787db); Merged 2026-12-25; QEMU-verified, not yet metal-verified | P-apcore v6 case: a quarantined MAC gets no IPv6 internet; a full-policy MAC passes; ND still works. |
| F02 | Medium | P1 | HBoot derives CDI = HKDF(OTP-SRK, PCR1) and hands over only the CDI; the kernel seals under the CDI. Advance the SVN per release and use the OTP thermometer floor. This changes HBoot bytes, so it ships by reflash. Plan a migration for existing sealed blobs. |  | QEMU: two kernels with different measurements derive different seal keys; a blob sealed by one fails to unseal under the other. |
| F04 | Medium | P1 | For Quarantine or isolated devices, count DNS as Infra only when the destination is the AP address (or force-redirect it to the AP resolver), and drop unparsable UDP/53 from those devices. Make the actionapi self-test (actionapi.rs:261) assert that DNS works to the AP and not to an arbitrary host. | #2874 (merged as 4f02787db); Merged 2026-12-25; QEMU-verified, not yet metal-verified | Self-test: an isolated MAC's DNS to the AP passes; DNS and raw UDP/53 to an outside host are dropped. |
| F05 | Medium | P1 | Keyed hash with a per-boot TRNG key; cap the probe length; per-client mapping quota. |  | Unit test: the computed adversarial key set yields a longest run below a fixed bound with the keyed hash; a per-client quota refuses the 129th (or chosen) mapping. |
| F09 | Medium | P1 | Keep the SNI's tail instead of its head (suffix matching needs the end), or store up to 253 bytes; flag SNI truncation and, for Shield-on devices, judge a truncated SNI on its retained suffix. Reject, do not silently drop, characters outside the hostname alphabet. |  | tlshello unit test: a 63-char label + blocked suffix gives Blocked; the KAT still passes. |
| F11 | Medium | P1 | Apply the F5 port-ownership check (lanport::heard_wired with the associated-station list) on eth1 whenever eth1 is live, not only with lanbridge; record the ingress port in the lease and refuse a binding from the other port; do not let a lookup move a NAT mapping to another interface without that check. | #2875 (merged as 44b3b9e67); Merged 2026-12-25; QEMU-verified, not yet metal-verified | Self-test: a wired frame carrying an associated station's MAC/IP is refused and counted; the station's NAT mapping keeps its interface; DHCPRELEASE from the wire for a radio lease is ignored. |
| F06 | Low | P2 | Verify a correct token before applying the global gate (still constant time and still counted), or exempt the configured management source; account per MAC or per /24. |  | mcauth unit test: global budget exhausted by other sources, owner token still accepted; wrong tokens still throttled. |
| F07 | Low | P2 | Count consecutive kind 1/2 crashes in the crash record; after K within N minutes stay up in a degraded mode (detection only) or fall back to the other slot, and report it. |  | Pure-function test of the decision over crash-record histories (as self_heal_allowed_after). |
| F08 | Low | P2 | Do not rely on smoltcp's Rand for security values: patch or wrap it so each draw comes from RNG200 or a ChaCha-based CSPRNG keyed from RNG200, or reseed per connection; for TCP, use an RFC 6528 ISN (keyed hash of the 4-tuple plus a clock). Consider offering the fix upstream. |  | Host test: two consecutive ISNs from the node's generator do not let the model above recover the state (candidate set empty or astronomically large). |
| F10 | Low | P2 | For Shield-on devices: drop or reassemble fragmented UDP/53; for TCP/53, keep a small per-connection buffer to reassemble the length-prefixed stream (or refuse TCP/53 except to the AP and inspect there); walk pipelined messages in a segment. |  | Self-test: a blocked name sent as two IP fragments, as a split-prefix TCP query, and as the second of two pipelined TCP queries is refused. |
| F12 | Low | P2 | Hand an ARP frame to the node only if its sender IP is the lease of its sender MAC (dh lease table); also require the Ethernet source to equal the ARP sender MAC. | Reported to the kernel session 2026-12-25 | A P-row: forged-sender ARP to the AP's address does not change the node's neighbour entry; a genuine one does. |
| F13 | Low | P2 | Verifiers (enrollment responder, Mission Control attestation view, control plane) treat ak_hw_bound=0 or the known software AK public key as 'not attested' and never pin it. Preferably stop embedding a shared private key: on blank OTP, sign with a per-boot random key and label it unattested, so a third party cannot forge quotes offline. Show 'attestation: none (OTP not provisioned)' in the UI. | Reported to the kernel session 2026-12-25 | A verifier test that a quote under the software AK public key is classified unattested; a host test that no HBoot build without otp-provision embeds a private AK. |

## Order

1. Merged 2026-12-25 (QEMU gate green; metal check owed, F-01's new boot loader first): F-01 (#2878), F-03 + F-04 (#2874), F-11 (#2875).
2. Merged 2026-12-25: F-05 (#2884), H-07b (#2902), F-09 (#2904), I-01/I-03 (#2886). In gate: F-12. F-08 needs an operator decision (smoltcp has no RNG hook). H-10: fix in progress (kernel session). F-10: operator agreed (drop UDP/53 first fragments; TCP/53 on the AP first); code after confirmation in the kernel session. F-07: needs the operator's policy. Counter for policy refusals: #2928 (merged); AC-2 rerun planned.
3. Waiting for the operator: F-02 (seal-key binding and SVN policy, pairs with the F-01 reflash), F-06 (which lockout fix), D-01 (new devices restricted until approved), F-13 (accepted Low, HBoot change, goes with F-02).

## Open hypotheses

- **H07** Excursion syscalls are not filtered (SYS_TASK_EXIT from a resident server). Hypothesis (code path confirmed, consequence unproven)
- **H10** Rule 126 never sees the SNI when a ClientHello spans two TCP segments. Strong indication (synthetic model: SNI outside the first 1460-byte segment in about 43-47% of Chrome-like post-quantum ClientHello orders); real-browser confirmation pending
- **H07b** Scheduler and capability syscalls are not refused during a bounded EL0 excursion. Hypothesis from source; QEMU row needed

## Informational

- **I01** The dev-key release check lives only in the factory script.
- **I02** Plain HTTP serves Mission Control only while the TLS host is not ready.
- **I03** The factory refuses a bench AP key but not a build-time uplink key.
- **I04** Time sync is nonce-checked but not authenticated; management DHCP xid comes from cntpct.
- **I05** Anchor record is checksummed, not MAC'd.
- **I06** Noise IK message-1 replay is a responder-side concern, outside the device.
