<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HSP test vectors: a command across a session, and a stored object (2026-12-17)

For checking an implementation byte for byte: the node's storage service on an HTP v2 session, a second client,
or a reviewer's own code.

- The same bytes are asserted by `os/conductor/hsp-link/tests/vectors.rs` and
  `os/conductor/hsp-client/tests/seal.rs` (`a_whole_object_is_stored_as_the_vectors_say`);
  section 4's by `os/conductor/hsp-client/tests/keys.rs`.
- They were computed by `hsp-vectors.py` beside this file, which uses no HookProbe code: ChaCha20-Poly1305
  written from RFC 8439 (it passes section 2.8.2), HKDF from RFC 5869 (it passes A.1), and the layouts from the
  written specifications.
- **Limit:** the script and the code have one author. It shows that the code does what the documents say; it is
  not the cryptographic review, and it says nothing about whether the construction is sound.

## 1. One command and its answer inside HTP v2

`hsp-v1-spec.md` section 3a; the record is `htp-v2-spec.md` section 6 with type byte `03`.

| | |
|---|---|
| Key, device to node | `0102…1f20` (bytes 0x01 to 0x20) |
| Key, node to device | `4142…5f60` (bytes 0x41 to 0x60) |
| The device's index | `0x0d0c0b0a` (the node addresses its records to it) |
| The node's index | `0x1d1c1b1a` |
| Exchange | 1 |
| Request | message `HELLO` (5 bytes), bulk data `bulk` |
| Answer | message `OK` (2 bytes), bulk data `data` |

Each record's plaintext is `03` followed by the frame.

| # | Way | Frame | Datagram |
|---|---|---|---|
| 1 | device to node, seq 0 | `01 01000000 00 01 0500 48454c4c4f62756c6b` (request, part 0 of 1) | `040000001a1b1c1d 0000000000000000 608bd61667c2a9389e4b7e15db92e25a8eb0e4c8e7a6ead69ee8c1586e9d573387f378` |
| 2 | node to device, seq 0 | `02 01000000 0100000000000000` (request acknowledged, part 0 held) | `040000000a0b0c0d 0000000000000000 2fdd3f6524a9190ad6dbded547a3fe1dcba85ffcb8698b281d677ac8fa1a` |
| 3 | node to device, seq 1 | `03 01000000 00 01 0200 4f4b64617461` (answer, part 0 of 1) | `040000000a0b0c0d 0100000000000000 d7ee97f8f174d9cd5762a8981b7ba76614fbf92a6f83cb790f81862b38b4d02d` |
| 4 | device to node, seq 1 | `04 01000000 0100000000000000` (answer acknowledged) | `040000001a1b1c1d 0100000000000000 63d141651384c808347073da5fcf9487de3f6783c0f0e5afdaaf231cea6e` |

The spaces are for reading only. Not covered here: a message in several parts, a part sent again, a key epoch
after the first (the record vectors of `docs/design/htp-v2-vectors.md` cover the rekey).

## 2. One object as the node stores it

`key-management.md` section 2a, suite 1, format 1. A draft: the format is not frozen.

| | |
|---|---|
| Object key | byte i is `7i + 1` mod 256 |
| Namespace key | byte i is `7i + 2` mod 256 |
| Wrap salt | bytes 0xa0 to 0xbf |
| Epoch | 7 |
| Place | namespace 1, object 42, generation 3 |
| Chunk 0 | `HookProbe` (9 bytes) |
| Chunk 1 | empty |
| Chunk 2 | 5,000 bytes, byte i is `31i + 5` mod 256 |
| The client's manifest bytes | `name: notes.txt` |

| What | Length | Value |
|---|---|---|
| Merkle root over the three plaintext chunks | 32 | `9d620a95165511d4d328471338d25020e68db7d39d61b5bc64633b5cc767d7cf` |
| Sealed chunk 0 | 4,096 | SHA-256 `864b06dc660ed3c7f31c6694278b8fc367f250a71368ec6018e2b593d069f209` |
| Sealed chunk 1 | 4,096 | SHA-256 `ed0fb95dbe893f286ff5764ef3213a78b5ad77eeeba99615af3345d7814c35ec` |
| Sealed chunk 2 | 8,192 | SHA-256 `1ee4c2b85121e2cd9cf6ecff5b35b2ec7ca18d663499a903eb2677f018cf28aa` |

The stored manifest, 151 bytes (head, salt, wrapped key and its tag, sealed manifest and its tag):

```
010100000007
a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf
b3d3da378582d3bfd6c8eaccc2765d0bc964f69171fbdcd8a86ba402754f6ac1 f1ba7a3211785121a941c4ed32fd478e
3b883c5816e609d816c739b55a0f402d573ddc80464f692f60a33c273ed91138e5d69e62bd4e43eaa493835d60dfd3b187 b30cf0ecbf4d2a00b41a2c49141cf006
```

## 3. What writing these found

**A chunk's 4-byte length is little-endian; every other number of the sealed format is big-endian** (the
derivation input, the epoch, the chunk count). No document said which. The script first wrote the length
big-endian and its chunks disagreed with the code's.

- Nothing is wrong on the wire or on a disk: the code seals and opens consistently.
- The script was set to what the code does, so on this one field it is no second opinion.
- `key-management.md` 2a now states the order. Making it big-endian like the rest would be a change of format;
  the format is a draft and nothing is stored under it outside tests, so it is cheap now and is listed for the
  review rather than done here.

## 4. The roster and the records beside it (2026-12-28)

`key-management.md` section 5a, suite 1, format 1; the code is `hsp_client::keys`. A draft like section 2.

- The same bytes are asserted by `os/conductor/hsp-client/tests/keys.rs`: `a_roster_and_its_recovery_record_are_stored_as_the_vectors_say`,
  `a_checkpoint_a_binding_and_a_link_are_stored_as_the_vectors_say`, `an_envelope_is_stored_as_the_vectors_say`.
  Each also reads the bytes back, so bytes the code did not write are accepted.
- The script signs with Ed25519 written from RFC 8032 (it passes section 7.1, test 2), makes X25519 keys from
  RFC 7748 (it passes section 6.1) and seals the envelope with HPKE written from RFC 9180 (it passes appendix
  A.2.1, the same suite). It uses none of the code's libraries.
- All six records agreed with the code on the first run. Nothing was found, and nothing in the script was set
  to what the code does.
- **Limit**, as above: one author. It also says nothing about signatures made with other randomness: both the
  script and the code sign deterministically.

| | |
|---|---|
| Node (the fingerprint of its identity key) | 32 bytes `07` |
| Namespace | 1 |
| First device, secret | 32 bytes `01`; signing key `03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7`, X25519 key `ab775ed36919de4f3f387b81f3b23d47afbbc298e7b704afd2b400fce67e330e` |
| Recovery key, secret | 32 bytes `4d`; signing key `d360bc7c6d4028f75a6951bb57d64eb15ac43c4f1da2f2d4a09afcb545c9c1a2`, X25519 key `8964101e1365c6cddc3e5fe7e633e742b2245aeee306365f067854fa20f2d81b` |
| A member's two keys | HKDF-SHA256 of the secret with no salt, info `hookprobe storage device sign v1` and `... device kex v1` (`recovery` for the recovery key); the first is the Ed25519 seed, the second the X25519 secret |

Entry 0, the first device adds itself (236 bytes: head with number, node, hash of the entry before; subject's two
keys; signer; signature):

```
485053520101000100000000
0707070707070707070707070707070707070707070707070707070707070707
0000000000000000000000000000000000000000000000000000000000000000
03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7
ab775ed36919de4f3f387b81f3b23d47afbbc298e7b704afd2b400fce67e330e
03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7
8edf76c0c40b62107e8af83fc190b98470b99c03b50d90bab74fc0ee97bedeb87bfbe114aea631859b6bb44267c695faded5e9d1fd27785b4baa26fce47d2903
```

Entry 1, the device names the recovery key (kind 2); the hash before is the SHA-256 of entry 0:

```
485053520101020100000001
0707070707070707070707070707070707070707070707070707070707070707
1a89c40eb27456697646d98341557e843c8d7fbf524ce8f1a02aba65c04fa320
d360bc7c6d4028f75a6951bb57d64eb15ac43c4f1da2f2d4a09afcb545c9c1a2
8964101e1365c6cddc3e5fe7e633e742b2245aeee306365f067854fa20f2d81b
03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7
bb1682185d15c0db9190509434c63507edf49129b5cca283ab902693d787a0ef63503ea27b7001e359ab6f692b87f3fbfbf63922779d5b9cc18640704d197d0e
```

The roster's head after both: length 2, SHA-256 of entry 1 `9f7ee95105aca7457be1fbe08f198b4b4319043063669620d80492bf10b20a82`.

The recovery record (`HPSA`, 172 bytes: head, node, length, head hash, the recovery signing key, its signature):

```
4850534101010100
0707070707070707070707070707070707070707070707070707070707070707
00000002
9f7ee95105aca7457be1fbe08f198b4b4319043063669620d80492bf10b20a82
d360bc7c6d4028f75a6951bb57d64eb15ac43c4f1da2f2d4a09afcb545c9c1a2
2395536cb8e0e36379e0ebce89308b7e4ac2680ff05793e2c025b3cf0aa0a470d85c6f3fd5b512c7202f2b9d3c98ea4a22ec59c6da306fff858ad0dfc51cea08
```

A checkpoint by the device (`HPSC`, 152 bytes): epoch 3, roster length 2, root generation 41:

```
48505343010101000000000300000002
0707070707070707070707070707070707070707070707070707070707070707
0000000000000029
03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7
ccfbeab50db4c41fa2109e691cb98a66090679c130763a8596bc66fade856c11ea0ad3ccdd55e01d36dc2ec640d4ab7700c27744f4c56ec5f5cd0014cd77bd04
```

The device's binding (`HPSB`, 144 bytes): the node knows it by number 5:

```
4850534201010100
0707070707070707070707070707070707070707070707070707070707070707
0000000000000005
03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7
ca2a08a4ad4b908e7dff8ae4d11e4b8e2a6503c1b2af360c2e65c343155967f46a53f28c89d3355ba770aad07679f197aee0544a76ada02beaccc938d1d41701
```

An epoch link (`HPSL`, 60 bytes): the key of epoch 3 (bytes `10` to `2f`) sealed under the key of epoch 4 (bytes
`50` to `6f`); the sealing key is HKDF-SHA256 of the newer key, no salt, info `hookprobe storage epoch link v1`
followed by the 12-byte head; nonce zero; the head is the associated data:

```
4850534c0101010000000003
565955b8ad7b221a4d8bd9d4798ae75821fc3cfc07a363efda976aaad6360dc3
75c7c81436b8f6062265c7bd80898e3e
```

An envelope (`HPSE`, 224 bytes): the namespace key of epoch 3 (32 bytes `42`) from the device to the recovery key,
ephemeral secret 32 bytes `56`, HPKE info `hookprobe storage namespace key v1`, the 80-byte head as associated
data (head, the recipient's X25519 key, the signer; then HPKE's `enc`, the sealed key, its tag, the signature):

```
48505345010101000000000300000002
8964101e1365c6cddc3e5fe7e633e742b2245aeee306365f067854fa20f2d81b
03a5b0a5bc3a29b1e119bc3834e279b693e5e1e3de47f8efa266947e402ed4a7
dccf9fc001b345c77474e76e1021bde04f7ea0ed8ee61f7f6f1a4e47a5af2f54
6fe6c9a6292535bf5b0d1c07ff29566cdb33d6585cd399d3aa8e554d7b3eb0ef
8c203c3b57b6fa129027d6339bf5098c
e4c7042b4732a6e03357081cda4392e66f18ffc4f49f3b741144efa17dba7493f1b428350d211dd72f66d93ef1910bb577fbe1b00537d6d7eb7839a64f653409
```
