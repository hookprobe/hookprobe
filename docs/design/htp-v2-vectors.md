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

## Device signature, suite 2 (ECDSA P-256; ADR 0083 amendment 1)

Asserted by `os/conductor/htp-wire/tests/device.rs`. Also checked by an independent P-256 ECDSA verifier
written in plain Python, which derives the same public key from the private scalar.

| | |
|---|---|
| Private scalar (test only) | `11` × 32 |
| Public key, SEC 1 uncompressed | `040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794` |
| Public key, SEC 1 compressed | `020217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed` |
| Handshake hash `h` | `48` × 32 |
| Signature `r ‖ s` (RFC 6979, low S) | `9ddd2bd5712b25a2f5055d3858ffa0cdfa1c88e07581b05b2ef418212a632f1f71df68e53c51f03db43bc9c7a97c64c4dd09c62945820759619e93465f7bd795` |

The message signed is the 32 bytes of `h`; ECDSA hashes it with SHA-256 internally. A verifier must refuse:
- the same signature with `s` replaced by `n − s` (high S);
- any DER encoding;
- anything not exactly 64 bytes.

## Renewed Shield lists (`htp-v2-spec.md` section 6a, 2026-12-29)

Asserted by `os/conductor/htp-wire/tests/renew.rs`. The same bytes, signatures included, came out of an Ed25519 written
in Python from RFC 8032, which passes the RFC's own test 2. The keys are for tests only: each is made from a seed of 32
equal bytes. Witness 1 has `11`, witness 3 `13`, the owner `21`, the list key `31`.

| | |
|---|---|
| Statement: list 2026122901, signed on 20261230 by witnesses 1 and 3; sums `b1` × 32 and `a1` × 32 | `4851524e57533100952ec4786e293501b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a101deba8af629416dd9bd45d5ed5c2c71c067c4ceefdb47ccc5ee8f8927eff84278441357a5c4425c326c110134eba5e43684ba0d7f9acf0db79ace51315c72bc08036fcd84e2c131018ba2ec00be0f82676c5c8ac12e6ef56f4c58ff91c30fad8d6d5b05dc825f0c57669b9a3ac0fab0fa35505225a5215faf76c4f6cc5dae6a0b0a` |
| Record: generation 1 admits the list key | `4851524e574b3100010000000000000048075a597e721a156e2e0799de5cc0c5324dc6e7eaf1cdd46250868ec53215dd21922589ea8907572e2da8e9b4c4b7727742ccbeb7d574029406b728ea0b92ca9cd5b31edaae8a43e6d54c360a8f1e8e2e213345fea11670785899c5a0899105` |
| Record: generation 2 withdraws it | `4851524e574b3100020000000000000000000000000000000000000000000000000000000000000000000000000000000c340be4486d49d8432f9acac40716af4d7f17d762ad1a8138f302ab86b1193f0094073126d051d9dedf8ff8e94b48a0d24a1b2c597b86181a7b57e4d9549200` |
| `ASK`, the newest statement | `01000000000000000000` |
| `ASK`, `BLOCK.TXT` of that list from byte 1,024 | `0103952ec47800040000` |
| `PART`, `ALLOW.TXT` whole, the 3 bytes `a.b` | `0204952ec4780000000003000000612e62` |
| `GONE`, `BLOCK.TXT` of that list | `0303952ec478` |
| `GONE`, no statement here | `030000000000` |
