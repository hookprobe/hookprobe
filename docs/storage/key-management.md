<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: key management (specification baseline v0.1.0)

Status: specification for review. Section 2 has a draft implementation (section 2a, 2026-12-13); nothing else
here is implemented. The suite is the initial candidate of ADR 0081 and has had no independent cryptographic
review, and neither has the draft.

## 1. Hierarchy

```
owner recovery key        held by the owner, offline
   └─ namespace key, epoch N     held by enrolled devices; the node stores only wrapped envelopes
        └─ object key (DEK)      random 256 bits, one per immutable object generation; stored wrapped by the namespace key
             └─ chunk keys       derived, one per chunk
```

## 2. Encrypting an object (on the client)

1. Generate a random 256-bit object key.
2. Split the file into chunks.
3. Derive a key per chunk with HKDF-SHA-256, with domain separation, from the object key and: the object UUID,
   the object generation, the chunk index, the format and suite identifiers.
4. Encrypt each chunk with ChaCha20-Poly1305 under its own key. Because each key is used for exactly one
   encryption, the nonce is fixed; a key and nonce pair is never used for two contents.
5. Build the Merkle tree over the plaintext chunks; put its root in the manifest.
6. Encrypt the manifest under a key derived from the object key in the same way (its own domain label).
7. Wrap the object key under the namespace key of the current epoch.
8. Upload ciphertext, the encrypted manifest and the wrapped key.

## 2a. The draft of section 2 (2026-12-13)

`os/conductor/hsp-client`, module `seal` (cargo feature `seal`). The cipher and the key derivation are the
RustCrypto crates (`chacha20poly1305`, `hkdf`, `sha2`); no primitive is written here.

**Built:** steps 1 to 8 (step 5, the Merkle root, since #2385). A file sealed on the client goes through the node's command core and comes
back equal; the node's disk holds no byte of the file or of its manifest in the clear (a test searches it).

**Choices the draft makes that section 2 does not state. Each needs the review's eye:**

| Point | The draft's choice | Why |
|---|---|---|
| Where a chunk's tag goes | A sealed chunk is whole blocks: 4 bytes of length (**little-endian**, the one number of this format that is; found 2026-12-17, `hsp-vectors.md` section 3), the data, zero padding, all encrypted, then the 16-byte tag | The node stores whole blocks. The node sees a chunk's size in blocks, not bytes |
| Derivation input | A fixed 40-byte `info`: label, suite, format, use, namespace, object, generation, chunk index | Fixed length, so no two uses give the same bytes. The object is the node's 32-bit number, not a UUID as step 3 says: HSP has no UUID today |
| Wrapping the object key | ChaCha20-Poly1305 under a key derived from the namespace key, a fresh random 32-byte salt and the place; the clear head (suite, format, epoch) is authenticated with it | A generation uploaded twice (after a failure) with two object keys would otherwise use one key and nonce twice. Not AES-KW, not HPKE: the suite has neither for this step |
| Truncation | The sealed manifest begins with the number of chunks | A chunk's key binds its index; nothing else would show that the last chunks are missing |
| The Merkle root (step 5) | RFC 9162's tree over the plaintext chunks (leaf SHA-256(0x00, chunk), node SHA-256(0x01, left, right)), sealed inside the manifest after the chunk count | Inside, because a hash of the plaintext in the clear would let the node test guesses of a file's content. The client checks it after opening every chunk |
| Overhead | 20 bytes a chunk; 136 bytes of the 1,024-byte manifest, leaving 888 for the client | |

**Reading:** `Opening` opens the manifest, then each chunk in order, and `finish` checks the chunk count and the
root. Tested: chunks left out at either end, swapped, given twice or skipped; a manifest naming fewer chunks,
more chunks or another root.

**Not built:** proofs for a single chunk against the root (a reader opens every chunk to check it), sections 3
to 5 (HPKE distribution, the roster, revocation, recovery), drawing randomness (the caller gives the
object key and the salt), keeping keys in a platform key store.

**Tests:** every length around the block edges; one bit changed at every byte of a chunk and of a stored
manifest; a chunk under another key, index, object, generation or namespace; 9,900 derived keys without a repeat;
a fixed vector, also computed by a separate script written from RFC 5869 and RFC 8439; a whole object (three chunks and the stored manifest) against `hsp-vectors.md`, whose script is kept beside it; the tree against
Certificate Transparency's published roots for 1 to 8 leaves and against the RFC's recursive definition for every
count up to 300. Keys are wiped when
dropped (`zeroize`); that is not tested. Section 8's list is otherwise open.

## 3. Distributing a namespace key

A namespace key is given to a device by HPKE (RFC 9180; X25519, HKDF-SHA-256, ChaCha20-Poly1305) to that
device's public key, by a device that already holds it or from the owner's recovery material. The envelope is
stored on the node. The construction is RFC 9180's, implemented against its test vectors, not an approximation.

## 3a. The device roster

The list of enrolled device public keys is a chain of entries, each signed by an already enrolled device (the
first signs its own at set-up, bound to the node identity it paired with). Revocations are signed entries too.
Clients verify the whole chain; **a device wraps a key only to a public key on a roster it has verified.** The node
stores and serves the roster and cannot change it. This is what stops a malicious node or administrator from
having a key wrapped to a public key of its own (threat model E1).

## 4. Revocation

When a device is lost the owner:
1. revokes it (the node rejects its sessions from that moment);
2. creates a new namespace key, epoch N+1;
3. re-wraps the object keys under the new namespace key (file contents are not rewritten);
4. gives the new key only to the devices that remain.

What revocation cannot do: remove plaintext or keys the device already copied, or protect objects created before
the revocation against someone who holds both that device's old epoch key and the objects' ciphertext (for
example from a stolen disk). Protecting those needs an explicit re-key of their contents, which is offered as a
separate, costly operation. The product says so.

## 5. Recovery

- If the recovery key is lost while a device remains, that device creates a new one and re-wraps the root; the old one is invalidated.

- At first set-up the owner receives an offline recovery key and a verified recovery export.
- Set-up is complete only after a recovery has been rehearsed with it.
- Recovery does not depend on any server of the vendor.
- A lost recovery key cannot be replaced by an administrator or by the vendor. **All devices and the recovery key
  lost means the data is lost.**

## 6. Agility and post-quantum

Every envelope, manifest and record names its suite and version. A new suite (for example one whose key
distribution uses a standardised ML-KEM construction) is added with a migration that re-wraps keys; file contents
are rewritten only if the bulk cipher changes. No custom hybrid is designed here.

## 7. On the device (the node)

The node holds: its own identity key (under heqk's key custody, outside the protocol server), device public keys,
capabilities, wrapped envelopes and ciphertext. It holds no namespace key, no object key and no recovery material.

## 8. Tests this specification requires

RFC vectors for every primitive and for HPKE; an interoperability test of HPKE against an independent
implementation; tampering with every field of a chunk, a manifest and an envelope; uniqueness of key and nonce
pairs across a large generated corpus; replay of an enrolment; revocation followed by an attempt with the old
epoch; a full recovery from the recovery key alone; zeroisation of keys in memory.
