<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HSP test vectors: a command across a session, and a stored object (2026-12-17)

For checking an implementation byte for byte: the node's storage service on an HTP v2 session, a second client,
or a reviewer's own code.

- The same bytes are asserted by `os/conductor/hsp-link/tests/vectors.rs` and
  `os/conductor/hsp-client/tests/seal.rs` (`a_whole_object_is_stored_as_the_vectors_say`).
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
