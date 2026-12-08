<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: key management (specification baseline v0.1.0)

Status: specification for review. Nothing here is implemented. The suite is the initial candidate of ADR 0081 and
has had no independent cryptographic review.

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
