# G19 wire format, version 1

What a device sends to the other end of its tunnel, and what it accepts from there. The device side is
`os/kernel/kernel/src/g19.rs`. **No other end configured means no tunnel:** a device runs on its own by default.
The channel is the PQ-hybrid Noise IK of `os/kernel/kernel/src/securechannel.rs`, the same as for enrollment.

"PoP" is the other end. A change of this format changes this page, the device and the PoP together.

| | |
|---|---|
| Handshake | the existing chunked msg1/msg2 framing, **unicast** UDP to `<pop>:7654`; msg1 payload = `sha256(device pk) ‖ ctr` (ctr LE64, ADR 0069: strictly increasing per device; the old `sha256(device pk)`-only payload is accepted until the device has once sent a counter); msg2 payload = tenant LE64. msg2 goes back to the msg1 source address/port. |
| Data | UDP `7655`, datagram = `"HQT1"(4) ‖ sid(8) ‖ LE64 seq ‖ ciphertext ‖ tag16` (`Session::seal_record` / `AntiReplayRx::open_record`, RFC 6479 window) |
| AD | `"HQT1" ‖ sid` |
| sid | `SHA-256("HQ-G19-sid-v1" ‖ Session.handshake_hash)[0..8]`, fresh per session, unlinkable |
| Endpoint | learned from, and re-bound on, every **authenticated** data record (roaming / NAT rebinding); a forged record never moves it |

Record plaintext = `type(1) ‖ body`:

| type | name | direction | body |
|---|---|---|---|
| `0x01` | DATA | both | one IPv4 packet (IPv6 reserved; dropped in v1) |
| `0x02` | KEEPALIVE | both | empty. The device sends it when idle 15 s; **the PoP echoes it**, so a device that hears nothing for ~45 s re-handshakes (e.g. after a PoP restart). |
| `0x03` | ASSIGN | PoP→dev | `inner_v4(4) ‖ plen(1) ‖ dns_v4(4) ‖ mtu LE16` |
| `0x04` | ADDR_REQ | dev→PoP | empty. Send right after the handshake (it also teaches the PoP the data endpoint). |
| `0x05` | CLOSE | both | `reason(1)`: 1 shutdown, 3 rekey (2 is reserved) |
| `0x06` | CAPS | both | `flags(1)`: bit 0 = "I follow in-session rekey epochs". Each side rekeys its own direction only after the peer's CAPS; the PoP answers a device's CAPS with its own. Older peers drop the unknown type, so they are never rekeyed at. |

In-session rekey (W4): a record's LE64 seq carries the key epoch in its high 32 bits and the record index in its
low 32 bits. Epoch e+1 uses `REKEY(k_e)` (Noise §11.3). A sender moves on at 2^20 records, 1 GiB or 1 h. A
receiver keeps the previous epoch for 5 s, then wipes it, and refuses older epochs. It moves forward only on a
record whose tag verifies (`securechannel::RecordTx` / `RecordRx`, shared with the device).

## What the device can rely on

- **Its own address only:** a packet whose source is not the address that the PoP assigned is dropped.
- **No way from device to device:** a packet to another address of the pool is dropped.
- **One live session per device:** a new handshake replaces the old session, whose keys are wiped.
- **Expiry:** a session ends after 120 s without traffic, and after 25 h in any case. The device makes a new handshake every 24 h.
- **No repeated first message (ADR 0069):** one whose counter is not above the highest accepted is refused.
- **Silence for unknown devices:** a device that is not on the PoP's list gets no answer at all.

## Duties of the device

Send the handshake unicast to the PoP from a signed config entry, and ADDR_REQ after Established. NAT the tunnelled LAN flows to the assigned inner /32. Clamp TCP MSS to `mtu-40`. Send KEEPALIVE when idle 15 s. Re-handshake on 45 s of silence and at 24 h. Tunnel policy (full or split) comes from the signed policy family.

IPv6 inside the tunnel (DATA with version 6) is reserved in version 1.
