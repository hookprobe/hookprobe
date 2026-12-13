<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HTP v2 transport record test vectors (2026-12-13)

For checking an implementation of HTP v2's record layer (`htp-v2-spec.md` sections 4 to 6) byte for byte. Asked
for by HomePods on #1815, for the kernel's control channel on the outer header.

The same vectors are asserted by `os/conductor/htp-wire/tests/vectors.rs`. Each was also checked against an
independent ChaCha20-Poly1305 written from RFC 8439, which passes the RFC's own vector (section 2.8.2). So the
nonce, the header as associated data and the rekey are checked against the RFC, not only against `htp-wire`.

## Inputs

| | |
|---|---|
| Sending key (from Noise Split()) | `0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20` |
| Receiver index | `0x0d0c0b0a` (on the wire, little-endian: `0a0b0c0d`) |
| Epoch length | 3 records (a test setting; the default is 2^20 records, 1 GiB or one hour) |

The four records are sent in order. The fourth is the first of epoch 1, under `REKEY(key)`.

## Records

| # | seq (epoch, index) | Plaintext (type byte first) | Datagram |
|---|---|---|---|
| 1 | 0, 0 | `00` (keepalive) | `040000000a0b0c0d 0000000000000000 6391ae819388c4b71703ecac7d2eaef42b` |
| 2 | 0, 1 | `01` + IPv4/UDP header, 28 bytes, 10.250.0.2 to 10.250.0.1 | `040000000a0b0c0d 0100000000000000 619040650f84c908343062da5fc56a5111eb480c00c7429ec0d7b71e7a024a9ae38f7b145249bc608938bf1a4b` |
| 3 | 0, 2 | `02a200030103` (`CLOSE`, reason 3) | `040000000a0b0c0d 0200000000000000 6ac4913b3f40a2ab4adcb0cc87d06a16dcf636b4c7dc` |
| 4 | 1, 0 | `00` (keepalive) | `040000000a0b0c0d 0000000001000000 c047af5720dea91a8be7e5e4fc35b367a4` |

Record 2's plaintext in full: `014500001c00000000401100000afa00020afa00010000000000000000`.

## How a datagram is made

Each datagram is three parts, shown with spaces in the table:
1. **The header:** `type ‖ 0 ‖ 0 0 ‖ index LE32`.
2. **The sequence:** `LE64 seq`, where `seq = epoch << 32 | index`.
3. **The ciphertext with its 16-byte tag:** ChaCha20-Poly1305, keyed as follows.
   - **Nonce:** four zero bytes, then `LE64(seq)`.
   - **Associated data:** the 8 header bytes.
   - **Key for epoch `e`:** `REKEY` applied `e` times to the sending key, where
     `REKEY(k) = ChaCha20-Poly1305(k, nonce = 0^4 ‖ LE64(2^64 - 1), aad = "", 0^32)`, first 32 bytes.
